// Package ike probes IPsec gateways with IKEv2 IKE_SA_INIT requests, one key
// exchange group at a time, and records which groups a gateway accepts. It
// stops before authentication: no SA is ever established.
//
// What it sends. For each group one IKE_SA_INIT request (RFC 7296 1.2) whose
// proposals offer only that group, with widely supported encryption, PRF and
// integrity transforms, a well-formed KE payload, a nonce and the NAT
// detection notifications. A second pass offers the best accepted classical
// group together with an ML-KEM additional key exchange (RFC 9370, Transform
// Type 6 "ADDKE1") to see whether hybrid post-quantum key exchange is on.
//
// What it never sends. IKE_AUTH, IKE_INTERMEDIATE or any other exchange. The
// private halves of the ephemeral keys are discarded when the request is
// built, so the probe could not complete a key exchange if it wanted to. It
// carries no identity and no credentials and guesses nothing.
//
// Load on the gateway. Requests are sent one at a time with a pause between
// them (500 ms by default), an unanswered request is retried at most once,
// and a host that answers nothing is given up on after a few groups. Each
// request leaves a half-open IKE SA on the responder until its own timer
// removes it; a full run creates about twenty.
//
// How answers are read (RFC 7296 2.6, 2.7, 3.10.1):
//   - SA + KE for the offered group: accepted.
//   - NO_PROPOSAL_CHOSEN: not accepted.
//   - INVALID_KE_PAYLOAD: carries the group the responder wants; recorded.
//   - COOKIE: the request is resent once with the cookie.
//   - nothing: recorded as a note. Gateways that only answer known peer
//     addresses, or that drop unacceptable proposals silently, look the same
//     as a closed port, so silence is never reported as "not supported".
//
// Limits: IKEv1-only gateways are noted, not probed. A gateway whose policy
// allows none of the offered encryption/PRF/integrity transforms rejects
// every group. For groups 22-24 the public value is in range but not in the
// prime-order subgroup, so a gateway that runs the RFC 6989 2.2 test may
// answer with an error; that is reported as inconclusive.
package ike

import (
	"context"
	"crypto/rand"
	"crypto/sha1" // NAT detection hash is SHA-1 by definition (RFC 7296 2.23)
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

// Source is the asset source of this collector. It is distinct from
// "external" so that the TLS recipes, which match on source and role, do
// not pick up IKE findings.
const Source = asset.SourceIKE

// Roles of emitted assets (attribute "role").
const (
	RoleAccepted           = "accepted"
	RoleResponderPreferred = "responder-preferred"
	RoleHybrid             = "hybrid-addke"
)

// Defaults and hard limits. The limits are part of the product's promise
// not to flood gateways, so Options cannot go below them.
const (
	DefaultPort    = "500"
	NATTPort       = "4500"
	DefaultTimeout = 2 * time.Second
	DefaultDelay   = 500 * time.Millisecond
	// MaxRetries is the most times one unanswered request is sent again.
	MaxRetries = 1
	// DefaultMaxSilent is how many groups in a row may go unanswered, on a
	// host that has never answered, before the probe gives up.
	DefaultMaxSilent = 4
)

// Options configure a probe. The zero value is ready to use.
type Options struct {
	// Exposure is copied to every asset (internet, internal, unknown).
	Exposure asset.Exposure
	// Timeout is how long to wait for an answer to one request. Default 2s.
	Timeout time.Duration
	// Delay is the pause between any two requests. Default 500ms. Negative
	// means no pause and is meant for tests against a local responder.
	Delay time.Duration
	// NoRetry disables the single retry of an unanswered request.
	NoRetry bool
	// Groups overrides DefaultGroups (IANA Transform Type 4 identifiers).
	// Unknown identifiers are skipped with a note.
	Groups []uint16
	// NoHybrid skips the RFC 9370 additional key exchange pass.
	NoHybrid bool
	// LargeMLKEMInit also offers ML-KEM-768 and ML-KEM-1024 alone in
	// IKE_SA_INIT. Off by default: see DefaultGroups.
	LargeMLKEMInit bool
	// MaxSilent overrides DefaultMaxSilent.
	MaxSilent int
}

func (o Options) timeout() time.Duration {
	if o.Timeout <= 0 {
		return DefaultTimeout
	}
	return o.Timeout
}

func (o Options) delay() time.Duration {
	switch {
	case o.Delay < 0:
		return 0
	case o.Delay == 0:
		return DefaultDelay
	}
	return o.Delay
}

func (o Options) maxSilent() int {
	if o.MaxSilent <= 0 {
		return DefaultMaxSilent
	}
	return o.MaxSilent
}

type outcome int

const (
	outSilent outcome = iota
	outAccepted
	outNoProposal
	outInvalidKE
	outOther // an answer that settles nothing: another error notify, IKEv1, malformed
)

// result is what one group probe found.
type result struct {
	outcome      outcome
	preferred    uint16 // group from INVALID_KE_PAYLOAD
	detail       string // for outOther
	addke        uint16 // ADDKE1 method the responder selected, 0 if none
	intermediate bool   // responder sent INTERMEDIATE_EXCHANGE_SUPPORTED
	cookie       bool   // responder asked for a cookie
	sent         int    // datagrams sent for this probe
}

type prober struct {
	conn      net.Conn
	marker    bool // port 4500: non-ESP marker
	opt       Options
	lastSend  time.Time
	sent      int
	answered  bool
	vendorIDs [][]byte
	natSrc    []byte
	natDst    []byte
	local     *net.UDPAddr
	remote    *net.UDPAddr
}

// Scan probes host:port (UDP, default 500) and returns one asset per
// accepted key exchange group. On port 4500 messages carry the non-ESP
// marker (RFC 3948). Unreachable or silent hosts produce notes, not errors;
// the error is non-nil only when ctx ends or the input is unusable.
func Scan(ctx context.Context, host, port string, opt Options) ([]asset.CryptoAsset, []asset.Note, error) {
	if host == "" {
		return nil, nil, errors.New("ike: empty host")
	}
	if port == "" {
		port = DefaultPort
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return nil, nil, fmt.Errorf("ike: bad port %q", port)
	}
	target := net.JoinHostPort(host, port)
	loc := "ike://" + target
	var notes []asset.Note
	note := func(format string, a ...any) {
		notes = append(notes, asset.Note{Target: loc, Probe: "ike", Detail: fmt.Sprintf(format, a...)})
	}

	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", target)
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		note("could not open a UDP socket to the host: %v", err)
		return nil, notes, nil
	}
	defer conn.Close()

	p := &prober{conn: conn, marker: port == NATTPort, opt: opt}
	p.local, _ = conn.LocalAddr().(*net.UDPAddr)
	p.remote, _ = conn.RemoteAddr().(*net.UDPAddr)

	ids := opt.Groups
	if len(ids) == 0 {
		ids = slices.Clone(DefaultGroups)
		if opt.LargeMLKEMInit {
			ids = append(ids, 36, 37)
		}
	}

	accepted := map[uint16]bool{}
	var acceptedOrder, rejected, silent []uint16
	preferred := map[uint16][]uint16{} // wanted group -> groups offered when told
	cookieSeen := false
	silentRun := 0

	for _, id := range ids {
		g, ok := LookupGroup(id)
		if !ok {
			note("group %d is not known to this probe; skipped", id)
			continue
		}
		if accepted[id] {
			continue
		}
		r, err := p.probe(ctx, g, nil)
		if err != nil {
			return nil, notes, err
		}
		cookieSeen = cookieSeen || r.cookie
		switch r.outcome {
		case outAccepted:
			accepted[id] = true
			acceptedOrder = append(acceptedOrder, id)
		case outNoProposal:
			rejected = append(rejected, id)
		case outInvalidKE:
			rejected = append(rejected, id)
			preferred[r.preferred] = append(preferred[r.preferred], id)
		case outOther:
			note("group %d (%s): inconclusive answer: %s", g.ID, g.Name, r.detail)
		case outSilent:
			silent = append(silent, id)
		}
		if r.outcome == outSilent && !p.answered {
			silentRun++
			if silentRun >= p.opt.maxSilent() {
				note("no IKEv2 answer to %d groups (%d datagrams); stopped. The port may be closed or filtered, or the gateway may only answer known peers. Nothing can be said about its key exchange groups.", silentRun, p.sent)
				return nil, notes, nil
			}
		}
	}

	if !p.answered {
		note("no IKEv2 answer (%d datagrams sent). Nothing can be said about the gateway's key exchange groups.", p.sent)
		return nil, notes, nil
	}
	if len(silent) > 0 {
		note("no answer for groups %s although the gateway answered others; it may drop proposals it does not accept. Not counted as rejected.", groupList(silent))
	}
	if cookieSeen {
		note("the gateway asked for a COOKIE (RFC 7296 2.6); requests were resent once with it")
	}

	// Second pass: RFC 9370 additional key exchange with ML-KEM.
	type hybrid struct{ base, kem Group }
	var hybrids []hybrid
	hybridProbed := false
	if base, ok := bestClassical(acceptedOrder); ok && !opt.NoHybrid {
		hybridProbed = true
		for _, kid := range hybridKEMs {
			kem, _ := LookupGroup(kid)
			r, err := p.probe(ctx, base, &kem)
			if err != nil {
				return nil, notes, err
			}
			switch {
			case r.outcome == outAccepted && r.addke == kem.ID:
				hybrids = append(hybrids, hybrid{base, kem})
				if !r.intermediate {
					note("%s: the gateway selected the additional key exchange but did not send INTERMEDIATE_EXCHANGE_SUPPORTED (RFC 9370 2.2.1 expects it)", HybridName(base, kem))
				}
			case r.outcome == outAccepted:
				note("%s: the gateway accepted the request but did not select the additional key exchange; counted as not supported", HybridName(base, kem))
			case r.outcome == outOther:
				note("%s: inconclusive answer: %s", HybridName(base, kem), r.detail)
			case r.outcome == outSilent:
				note("%s: no answer; not counted as rejected", HybridName(base, kem))
			}
		}
	}

	if len(acceptedOrder) == 0 && len(preferred) == 0 {
		note("the gateway answered but accepted none of the %d offered groups. Its policy may require encryption, PRF or integrity transforms the probe does not offer, or restrict peers.", len(ids))
		return nil, notes, nil
	}

	// Build assets.
	product, vendorAttr := p.vendors()
	var acceptedNames, rejectedNames, pqNames []string
	for _, id := range acceptedOrder {
		g, _ := LookupGroup(id)
		acceptedNames = append(acceptedNames, g.Algorithm)
		if g.PostQuantum() {
			pqNames = append(pqNames, g.Algorithm)
		}
	}
	for _, h := range hybrids {
		pqNames = append(pqNames, HybridName(h.base, h.kem))
	}
	for _, id := range rejected {
		g, _ := LookupGroup(id)
		rejectedNames = append(rejectedNames, g.Algorithm)
	}
	base := func(role string) map[string]string {
		m := map[string]string{
			"system_type":     asset.SystemIPsec,
			"role":            role,
			"ike_version":     "2",
			"groups_accepted": strings.Join(acceptedNames, ","),
		}
		if vendorAttr != "" {
			m["vendor_ids"] = vendorAttr
		}
		return m
	}
	groupAttrs := func(m map[string]string, g Group) {
		m["ike_group"] = strconv.Itoa(int(g.ID))
		m["ike_group_name"] = g.Name
		if g.Deprecated != "" {
			m["deprecated_group"] = "true"
			m["deprecated_status"] = g.Deprecated
			m["deprecated_source"] = "RFC 8247 section 2.4: group " + strconv.Itoa(int(g.ID)) + " " + g.Deprecated
		}
	}
	var out []asset.CryptoAsset
	emit := func(alg string, bits int, conf asset.Confidence, observed string, attrs map[string]string) {
		a := asset.CryptoAsset{
			Source: Source, Location: loc, Usage: asset.UsageKeyExchange,
			Algorithm: alg, KeyBits: bits, Exposure: opt.Exposure, Confidence: conf,
			Product:    product,
			Evidence:   asset.Evidence{Observed: observed},
			Attributes: attrs,
		}
		a.Finalize()
		out = append(out, a)
	}

	for _, h := range hybrids {
		attrs := base(RoleHybrid)
		groupAttrs(attrs, h.base)
		attrs["addke1"] = h.kem.Algorithm
		attrs["addke1_id"] = strconv.Itoa(int(h.kem.ID))
		attrs["base_group"] = h.base.Algorithm
		emit(HybridName(h.base, h.kem), 0, asset.ConfidenceHigh,
			fmt.Sprintf("IKE_SA_INIT response selected group %d (%s) with ADDKE1 %d (%s), RFC 9370", h.base.ID, h.base.Name, h.kem.ID, h.kem.Name), attrs)
	}
	for _, id := range acceptedOrder {
		g, _ := LookupGroup(id)
		attrs := base(RoleAccepted)
		groupAttrs(attrs, g)
		if offered, ok := preferred[id]; ok {
			attrs["responder_preferred"] = "true"
			attrs["preferred_over"] = groupList(offered)
		}
		emit(g.Algorithm, g.Bits, asset.ConfidenceHigh,
			fmt.Sprintf("IKE_SA_INIT response with SA and KE payloads for group %d (%s) offered alone", g.ID, g.Name), attrs)
	}
	var prefIDs []uint16
	for id := range preferred {
		if !accepted[id] {
			prefIDs = append(prefIDs, id)
		}
	}
	slices.Sort(prefIDs)
	for _, id := range prefIDs {
		g, ok := LookupGroup(id)
		if !ok {
			note("the gateway asked for group %d in INVALID_KE_PAYLOAD; this probe does not know that group", id)
			continue
		}
		attrs := base(RoleResponderPreferred)
		groupAttrs(attrs, g)
		attrs["preferred_over"] = groupList(preferred[id])
		emit(g.Algorithm, g.Bits, asset.ConfidenceMedium,
			fmt.Sprintf("INVALID_KE_PAYLOAD notification asked for group %d (%s) when offered %s", g.ID, g.Name, groupList(preferred[id])), attrs)
	}

	// The first asset is the summary: hybrids first, then the strongest
	// accepted group.
	if len(out) > 0 {
		sort.SliceStable(out, func(i, j int) bool { return assetRank(out[i]) < assetRank(out[j]) })
		s := out[0].Attributes
		s["summary"] = "true"
		s["pq_supported"] = strconv.FormatBool(len(pqNames) > 0)
		s["pq_hybrid_probed"] = strconv.FormatBool(hybridProbed)
		if len(pqNames) > 0 {
			s["pq_groups_supported"] = strings.Join(pqNames, ",")
		}
		if len(rejectedNames) > 0 {
			s["groups_rejected"] = strings.Join(rejectedNames, ",")
		}
	}
	return out, notes, nil
}

// classicalRank orders classical groups for the hybrid pass and the summary:
// P-384 first (the CNSA 1.0 curve the advisory keeps), then P-521, large
// MODP, and the rest.
var classicalRank = []uint16{20, 21, 16, 15, 17, 18, 19, 31, 32, 14, 24, 23, 5, 2, 22, 1}

func bestClassical(accepted []uint16) (Group, bool) {
	for _, id := range classicalRank {
		if slices.Contains(accepted, id) {
			return LookupGroup(id)
		}
	}
	return Group{}, false
}

func assetRank(a asset.CryptoAsset) int {
	id, _ := strconv.Atoi(a.Attributes["ike_group"])
	g, _ := LookupGroup(uint16(id))
	switch {
	case a.Attributes["role"] == RoleHybrid:
		if a.Attributes["addke1_id"] == "37" {
			return 0
		}
		return 1
	case a.Attributes["role"] == RoleResponderPreferred:
		return 1000 + id
	case g.PostQuantum():
		return 10 + (40 - id)
	}
	if i := slices.Index(classicalRank, uint16(id)); i >= 0 {
		return 100 + i
	}
	return 900
}

func groupList(ids []uint16) string {
	s := make([]string, 0, len(ids))
	for _, id := range ids {
		if g, ok := LookupGroup(id); ok {
			s = append(s, fmt.Sprintf("%d (%s)", id, g.Name))
		} else {
			s = append(s, strconv.Itoa(int(id)))
		}
	}
	return strings.Join(s, ", ")
}

// vendors returns a product hint and the vendor_ids attribute.
func (p *prober) vendors() (product, attr string) {
	var names, all []string
	for _, id := range p.vendorIDs {
		n, known := vendorName(id)
		if known && !slices.Contains(names, n) {
			names = append(names, n)
		}
		if !slices.Contains(all, n) {
			all = append(all, n)
		}
	}
	return strings.Join(names, ", "), strings.Join(all, ",")
}

// buildInit builds an IKE_SA_INIT request offering exactly one key exchange
// group and, when addke is set, exactly one ADDKE1 method.
//
// Two proposals are needed because RFC 7296 3.3 forbids mixing AEAD and
// non-AEAD ciphers in one proposal. Several PRF and integrity algorithms
// are offered so that the answer depends on the group, not on them.
func buildInit(spi [8]byte, nonce []byte, g Group, ke []byte, addke *Group, cookie, natSrc, natDst []byte) []byte {
	tail := []transform{{Type: transformKE, ID: g.ID}}
	if addke != nil {
		tail = append(tail, transform{Type: transformADDKE1, ID: addke.ID})
	}
	prf := []transform{
		{Type: transformPRF, ID: prfHMACSHA2256},
		{Type: transformPRF, ID: prfHMACSHA2384},
		{Type: transformPRF, ID: prfHMACSHA2512},
		{Type: transformPRF, ID: prfHMACSHA1},
	}
	aead := []transform{
		{Type: transformENCR, ID: encrAESGCM16, KeyLen: 256},
		{Type: transformENCR, ID: encrAESGCM16, KeyLen: 128},
	}
	cbc := []transform{
		{Type: transformENCR, ID: encrAESCBC, KeyLen: 256},
		{Type: transformENCR, ID: encrAESCBC, KeyLen: 128},
		{Type: transformINTEG, ID: integSHA2256128},
		{Type: transformINTEG, ID: integSHA2384192},
		{Type: transformINTEG, ID: integSHA2512256},
		{Type: transformINTEG, ID: integHMACSHA196},
	}
	props := []proposal{
		{Num: 1, Protocol: protoIKE, Transforms: slices.Concat(aead, prf, tail)},
		{Num: 2, Protocol: protoIKE, Transforms: slices.Concat(cbc, prf, tail)},
	}
	m := &message{SPIi: spi, Version: ikeVersion2, Exchange: exchangeSAInit, Flags: flagInitiator}
	if len(cookie) > 0 {
		// RFC 7296 2.6: the cookie notification comes first.
		m.Payloads = append(m.Payloads, payload{payloadNotify, marshalNotify(notifyCookie, cookie)})
	}
	m.Payloads = append(m.Payloads,
		payload{payloadSA, marshalSA(props)},
		payload{payloadKE, marshalKE(g.ID, ke)},
		payload{payloadNonce, nonce},
		payload{payloadNotify, marshalNotify(notifyNATDetectionSourceIP, natSrc)},
		payload{payloadNotify, marshalNotify(notifyNATDetectionDestIP, natDst)},
		payload{payloadNotify, marshalNotify(notifyFragmentationSupport, nil)},
	)
	if addke != nil {
		// RFC 9370 2.2.1 / RFC 9242: additional key exchanges need
		// IKE_INTERMEDIATE, so both peers must announce support for it.
		m.Payloads = append(m.Payloads, payload{payloadNotify, marshalNotify(notifyIntermediateSupport, nil)})
	}
	return m.marshal()
}

// natHash is the NAT detection payload data: SHA-1 of SPIs, address and
// port (RFC 7296 2.23).
func natHash(spii, spir [8]byte, addr *net.UDPAddr) []byte {
	h := sha1.New()
	h.Write(spii[:])
	h.Write(spir[:])
	if addr != nil {
		ip := addr.IP
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
		h.Write(ip)
		var port [2]byte
		binary.BigEndian.PutUint16(port[:], uint16(addr.Port))
		h.Write(port[:])
	}
	return h.Sum(nil)
}

// probe offers one group (plus an optional ADDKE1 method) and classifies
// the answer. It sends at most 1 request + MaxRetries retries + 1 resend
// with a cookie.
func (p *prober) probe(ctx context.Context, g Group, addke *Group) (result, error) {
	var res result
	ke, err := keyExchangeData(g)
	if err != nil {
		return res, err
	}
	var spi [8]byte
	nonce := make([]byte, 32)
	if _, err := rand.Read(spi[:]); err != nil {
		return res, err
	}
	if _, err := rand.Read(nonce); err != nil {
		return res, err
	}
	var zero [8]byte
	natSrc, natDst := natHash(spi, zero, p.local), natHash(spi, zero, p.remote)

	retries := MaxRetries
	if p.opt.NoRetry {
		retries = 0
	}
	var cookie []byte
	for {
		req := buildInit(spi, nonce, g, ke, addke, cookie, natSrc, natDst)
		m, err := p.roundTrip(ctx, req, spi)
		res.sent++
		if err != nil {
			return res, err
		}
		if m == nil {
			if retries > 0 {
				retries--
				continue
			}
			res.outcome = outSilent
			return res, nil
		}
		p.answered = true
		p.collectVendorIDs(m)
		if m.Version>>4 != 2 {
			res.outcome, res.detail = outOther, fmt.Sprintf("answer has IKE major version %d (IKEv1-only gateway?)", m.Version>>4)
			return res, nil
		}
		ns := m.notifies()
		_, hasSA := m.first(payloadSA)
		if c, ok := findNotify(ns, notifyCookie); ok && !hasSA {
			res.cookie = true
			if cookie != nil {
				res.outcome, res.detail = outOther, "the gateway asked for a COOKIE again after one was returned"
				return res, nil
			}
			if len(c.Data) == 0 || len(c.Data) > 64 { // RFC 7296 3.10.1: 1 to 64 octets
				res.outcome, res.detail = outOther, "COOKIE notification with invalid length"
				return res, nil
			}
			cookie = slices.Clone(c.Data)
			continue
		}
		p.classify(m, ns, g, &res)
		return res, nil
	}
}

func findNotify(ns []notify, typ uint16) (notify, bool) {
	for _, n := range ns {
		if n.Type == typ {
			return n, true
		}
	}
	return notify{}, false
}

func (p *prober) classify(m *message, ns []notify, g Group, res *result) {
	if _, ok := findNotify(ns, notifyNoProposalChosen); ok {
		res.outcome = outNoProposal
		return
	}
	if n, ok := findNotify(ns, notifyInvalidKEPayload); ok {
		if len(n.Data) != 2 { // RFC 7296 1.3: a 2-octet group number
			res.outcome, res.detail = outOther, "INVALID_KE_PAYLOAD without a group number"
			return
		}
		res.outcome, res.preferred = outInvalidKE, binary.BigEndian.Uint16(n.Data)
		return
	}
	saBody, hasSA := m.first(payloadSA)
	keBody, hasKE := m.first(payloadKE)
	if hasSA && hasKE {
		props, err := parseSA(saBody)
		keGroup, _, kerr := parseKE(keBody)
		if err != nil || kerr != nil || len(props) != 1 {
			res.outcome, res.detail = outOther, "response SA or KE payload is malformed"
			return
		}
		selected := uint16(0)
		for _, t := range props[0].Transforms {
			switch t.Type {
			case transformKE:
				selected = t.ID
			case transformADDKE1:
				res.addke = t.ID
			}
		}
		if selected != g.ID || keGroup != g.ID {
			res.outcome = outOther
			res.detail = fmt.Sprintf("response selected group %d (KE payload group %d), not the offered group", selected, keGroup)
			return
		}
		_, res.intermediate = findNotify(ns, notifyIntermediateSupport)
		res.outcome = outAccepted
		return
	}
	for _, n := range ns {
		if n.Type < 16384 { // error types, RFC 7296 3.10.1
			res.outcome, res.detail = outOther, "error notification "+notifyName(n.Type)
			return
		}
	}
	res.outcome, res.detail = outOther, "response without SA and KE payloads and without an error notification"
}

func notifyName(t uint16) string {
	switch t {
	case notifyInvalidMajorVersion:
		return "INVALID_MAJOR_VERSION (5)"
	case notifyInvalidSyntax:
		return "INVALID_SYNTAX (7)"
	case notifyNoProposalChosen:
		return "NO_PROPOSAL_CHOSEN (14)"
	case notifyInvalidKEPayload:
		return "INVALID_KE_PAYLOAD (17)"
	}
	return "type " + strconv.Itoa(int(t))
}

func (p *prober) collectVendorIDs(m *message) {
	for _, pl := range m.Payloads {
		if pl.Type != payloadVendor || len(pl.Body) == 0 || len(p.vendorIDs) >= 32 {
			continue
		}
		if !slices.ContainsFunc(p.vendorIDs, func(b []byte) bool { return hex.EncodeToString(b) == hex.EncodeToString(pl.Body) }) {
			p.vendorIDs = append(p.vendorIDs, slices.Clone(pl.Body))
		}
	}
}

// roundTrip sends one request, after the inter-request pause, and waits for
// the matching response. It returns nil, nil when nothing arrived in time.
func (p *prober) roundTrip(ctx context.Context, req []byte, spi [8]byte) (*message, error) {
	if !p.lastSend.IsZero() {
		if wait := p.opt.delay() - time.Since(p.lastSend); wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return nil, ctx.Err()
			case <-t.C:
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if p.marker {
		req = append(make([]byte, nonESPMarkerLen), req...)
	}
	p.lastSend = time.Now()
	p.sent++
	deadline := p.lastSend.Add(p.opt.timeout())
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = p.conn.SetDeadline(deadline)
	// Stop waiting at once when ctx is cancelled.
	stop := context.AfterFunc(ctx, func() { _ = p.conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	if _, err := p.conn.Write(req); err != nil {
		// An ICMP error from an earlier datagram can surface here; treat it
		// as silence.
		return nil, ctx.Err()
	}
	buf := make([]byte, maxDatagram)
	for {
		n, err := p.conn.Read(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return nil, nil
			}
			// ICMP port unreachable (ECONNREFUSED) and the like: no answer.
			return nil, nil
		}
		b := buf[:n]
		if p.marker {
			if n < nonESPMarkerLen || binary.BigEndian.Uint32(b) != 0 {
				continue // ESP or keepalive, not IKE
			}
			b = b[nonESPMarkerLen:]
		}
		m, err := parseMessage(b)
		if err != nil || m.SPIi != spi {
			continue // not an answer to this request
		}
		// IKEv1 headers have no response flag; an IKEv1 answer is passed up
		// so that it can be noted.
		if m.Version>>4 == 2 && (m.Flags&flagResponse == 0 || m.Exchange != exchangeSAInit || m.MsgID != 0) {
			continue
		}
		return m, nil
	}
}
