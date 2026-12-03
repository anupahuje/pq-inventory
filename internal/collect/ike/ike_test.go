package ike

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

// fake is a local UDP IKEv2 responder. It answers IKE_SA_INIT only and
// records every datagram it gets.
type fake struct {
	t    *testing.T
	conn *net.UDPConn

	accept    []uint16          // groups answered with SA+KE
	redirect  map[uint16]uint16 // group -> INVALID_KE_PAYLOAD with this group
	silentOn  []uint16          // groups never answered
	dropFirst []uint16          // groups whose first request is dropped
	syntaxOn  []uint16          // groups answered with INVALID_SYNTAX
	addke     []uint16          // ADDKE1 methods supported
	cookie    bool              // require a cookie
	cookieBad bool              // never accept the cookie
	marker    bool              // expect and send the non-ESP marker
	vendorIDs [][]byte
	ikev1     bool // answer with an IKEv1 header
	ignoreKE  bool // accept ADDKE requests but leave ADDKE1 out of the answer

	mu       sync.Mutex
	times    []time.Time
	requests []*message
	bad      []string
	seen     map[uint16]int
}

var testCookie = []byte("cookie-0123456789")

func newFake(t *testing.T, f *fake) (host, port string) {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	f.t, f.conn, f.seen = t, c, map[uint16]int{}
	t.Cleanup(func() { c.Close() })
	go f.serve()
	a := c.LocalAddr().(*net.UDPAddr)
	return "127.0.0.1", itoa(a.Port)
}

func itoa(n int) string { return strconv.Itoa(n) }

func (f *fake) fail(s string) {
	f.mu.Lock()
	f.bad = append(f.bad, s)
	f.mu.Unlock()
}

func (f *fake) serve() {
	buf := make([]byte, maxDatagram)
	for {
		n, from, err := f.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		b := slices.Clone(buf[:n])
		if f.marker {
			if len(b) < 4 || !bytes.Equal(b[:4], []byte{0, 0, 0, 0}) {
				f.fail("missing non-ESP marker")
				continue
			}
			b = b[4:]
		}
		m, err := parseMessage(b)
		if err != nil {
			f.fail("unparseable request: " + err.Error())
			continue
		}
		f.mu.Lock()
		f.times = append(f.times, time.Now())
		f.requests = append(f.requests, m)
		f.mu.Unlock()
		if resp := f.answer(m, from); resp != nil {
			if f.marker {
				resp = append([]byte{0, 0, 0, 0}, resp...)
			}
			f.conn.WriteToUDP(resp, from)
		}
	}
}

func (f *fake) reply(req *message, pls ...payload) []byte {
	r := &message{SPIi: req.SPIi, Version: ikeVersion2, Exchange: exchangeSAInit, Flags: flagResponse, Payloads: pls}
	copy(r.SPIr[:], "RESPONDR")
	for _, v := range f.vendorIDs {
		r.Payloads = append(r.Payloads, payload{payloadVendor, v})
	}
	return r.marshal()
}

func (f *fake) answer(m *message, from *net.UDPAddr) []byte {
	// The probe must never go past IKE_SA_INIT.
	if m.Exchange != exchangeSAInit || m.MsgID != 0 || m.Flags != flagInitiator || m.Version != ikeVersion2 {
		f.fail("request is not an initial IKE_SA_INIT")
		return nil
	}
	if f.ikev1 {
		r := &message{SPIi: m.SPIi, Version: 0x10, Exchange: 5}
		return r.marshal()
	}
	saBody, ok1 := m.first(payloadSA)
	keBody, ok2 := m.first(payloadKE)
	nonce, ok3 := m.first(payloadNonce)
	if !ok1 || !ok2 || !ok3 || len(nonce) < 16 || len(nonce) > 256 {
		f.fail("request lacks SA, KE or a valid nonce")
		return nil
	}
	props, err := parseSA(saBody)
	if err != nil || len(props) == 0 {
		f.fail("bad SA")
		return nil
	}
	group, keData, _ := parseKE(keBody)
	g, known := LookupGroup(group)
	if !known || len(keData) != g.keLen {
		f.fail("KE payload has the wrong length for its group")
		return f.reply(m, payload{payloadNotify, marshalNotify(notifyInvalidSyntax, nil)})
	}
	// Every proposal must offer exactly this one group.
	var addke uint16
	for _, p := range props {
		nKE, nADD := 0, 0
		for _, tr := range p.Transforms {
			switch tr.Type {
			case transformKE:
				nKE++
				if tr.ID != group {
					f.fail("proposal group differs from KE payload group")
				}
			case transformADDKE1:
				nADD++
				addke = tr.ID
			}
		}
		if nKE != 1 || nADD > 1 {
			f.fail("proposal offers more than one group")
		}
	}
	ns := m.notifies()
	if _, ok := findNotify(ns, notifyNATDetectionSourceIP); !ok {
		f.fail("no NAT_DETECTION_SOURCE_IP")
	}
	if n, ok := findNotify(ns, notifyNATDetectionDestIP); !ok {
		f.fail("no NAT_DETECTION_DESTINATION_IP")
	} else {
		var zero [8]byte
		if !bytes.Equal(n.Data, natHash(m.SPIi, zero, f.conn.LocalAddr().(*net.UDPAddr))) {
			f.fail("NAT_DETECTION_DESTINATION_IP hash is wrong")
		}
	}
	if _, ok := findNotify(ns, notifyIntermediateSupport); addke != 0 && !ok {
		f.fail("ADDKE offered without INTERMEDIATE_EXCHANGE_SUPPORTED")
	}

	f.mu.Lock()
	f.seen[group]++
	count := f.seen[group]
	f.mu.Unlock()
	if slices.Contains(f.silentOn, group) || (slices.Contains(f.dropFirst, group) && count == 1) {
		return nil
	}
	if f.cookie {
		c, ok := findNotify(ns, notifyCookie)
		if !ok || f.cookieBad {
			return f.reply(m, payload{payloadNotify, marshalNotify(notifyCookie, testCookie)})
		}
		if !bytes.Equal(c.Data, testCookie) || m.Payloads[0].Type != payloadNotify {
			f.fail("cookie not returned as the first payload")
			return nil
		}
	}
	if slices.Contains(f.syntaxOn, group) {
		return f.reply(m, payload{payloadNotify, marshalNotify(notifyInvalidSyntax, nil)})
	}
	if want, ok := f.redirect[group]; ok {
		return f.reply(m, payload{payloadNotify, marshalNotify(notifyInvalidKEPayload, []byte{byte(want >> 8), byte(want)})})
	}
	if !slices.Contains(f.accept, group) || (addke != 0 && !slices.Contains(f.addke, addke) && !f.ignoreKE) {
		return f.reply(m, payload{payloadNotify, marshalNotify(notifyNoProposalChosen, nil)})
	}
	sel := proposal{Num: 1, Protocol: protoIKE, Transforms: []transform{
		{Type: transformENCR, ID: encrAESGCM16, KeyLen: 256},
		{Type: transformPRF, ID: prfHMACSHA2256},
		{Type: transformKE, ID: group},
	}}
	pls := []payload{}
	if addke != 0 && !f.ignoreKE {
		sel.Transforms = append(sel.Transforms, transform{Type: transformADDKE1, ID: addke})
		pls = append(pls, payload{payloadNotify, marshalNotify(notifyIntermediateSupport, nil)})
	}
	respKE := make([]byte, g.keLen)
	pls = append([]payload{
		{payloadSA, marshalSA([]proposal{sel})},
		{payloadKE, marshalKE(group, respKE)},
		{payloadNonce, make([]byte, 32)},
	}, pls...)
	return f.reply(m, pls...)
}

func (f *fake) check(t *testing.T) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, b := range f.bad {
		t.Errorf("responder saw a bad request: %s", b)
	}
}

func fastOpt() Options {
	return Options{Timeout: 150 * time.Millisecond, Delay: -1, Exposure: asset.ExposureInternal}
}

func scan(t *testing.T, f *fake, opt Options) ([]asset.CryptoAsset, []asset.Note) {
	t.Helper()
	host, port := newFake(t, f)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	as, notes, err := Scan(ctx, host, port, opt)
	if err != nil {
		t.Fatal(err)
	}
	f.check(t)
	return as, notes
}

func byAlg(as []asset.CryptoAsset) map[string]asset.CryptoAsset {
	m := map[string]asset.CryptoAsset{}
	for _, a := range as {
		m[a.Algorithm] = a
	}
	return m
}

func notesText(ns []asset.Note) string {
	var s []string
	for _, n := range ns {
		s = append(s, n.Detail)
	}
	return strings.Join(s, "\n")
}

func TestScanClassicalGateway(t *testing.T) {
	f := &fake{
		accept:    []uint16{2, 14, 19, 20, 24},
		vendorIDs: [][]byte{md5sum("strongSwan"), []byte("CISCO-DELETE-REASON"), {0xde, 0xad, 0xbe, 0xef}},
	}
	as, notes := scan(t, f, fastOpt())
	m := byAlg(as)
	want := []string{"DH-1024", "DH-2048", "ECDH-P256", "ECDH-P384", "DH-2048-256"}
	if len(as) != len(want) {
		t.Fatalf("got %d assets %v, want %v", len(as), keys(m), want)
	}
	for _, w := range want {
		a, ok := m[w]
		if !ok {
			t.Fatalf("missing asset %s in %v", w, keys(m))
		}
		if a.Source != Source || a.Usage != asset.UsageKeyExchange || !strings.HasPrefix(a.Location, "ike://127.0.0.1:") ||
			a.Exposure != asset.ExposureInternal || a.ID == "" || asset.SystemType(a) != asset.SystemIPsec {
			t.Errorf("%s: bad common fields: %+v", w, a)
		}
		if a.Attributes["role"] != RoleAccepted || a.Attributes["ike_version"] != "2" {
			t.Errorf("%s: attributes %v", w, a.Attributes)
		}
		if a.Product != "strongSwan, Cisco" || a.Attributes["vendor_ids"] != "strongSwan,Cisco,hex:deadbeef" {
			t.Errorf("%s: product %q vendor_ids %q", w, a.Product, a.Attributes["vendor_ids"])
		}
	}
	if m["DH-2048"].KeyBits != 2048 || m["DH-2048-256"].KeyBits != 2048 {
		t.Error("MODP assets must carry KeyBits")
	}
	for alg, status := range map[string]string{"DH-1024": "SHOULD NOT", "DH-2048-256": "SHOULD NOT"} {
		a := m[alg].Attributes
		if a["deprecated_group"] != "true" || a["deprecated_status"] != status || !strings.Contains(a["deprecated_source"], "RFC 8247") {
			t.Errorf("%s: deprecation attributes %v", alg, a)
		}
	}
	if _, ok := m["DH-2048"].Attributes["deprecated_group"]; ok {
		t.Error("group 14 is not deprecated")
	}
	// Summary is the first asset: P-384, no post-quantum.
	s := as[0]
	if s.Algorithm != "ECDH-P384" || s.Attributes["summary"] != "true" || s.Attributes["pq_supported"] != "false" ||
		s.Attributes["pq_hybrid_probed"] != "true" || !strings.Contains(s.Attributes["groups_rejected"], "DH-768") {
		t.Errorf("summary asset: %s %v", s.Algorithm, s.Attributes)
	}
	for _, a := range as[1:] {
		if a.Attributes["summary"] != "" || a.Attributes["pq_supported"] != "" {
			t.Errorf("%s must not be a summary", a.Algorithm)
		}
	}
	// One request per default group, plus two hybrid offers on P-384.
	if got, want := len(f.requests), len(DefaultGroups)+len(hybridKEMs); got != want {
		t.Errorf("responder got %d requests, want %d", got, want)
	}
	if len(notes) != 0 {
		t.Errorf("unexpected notes: %s", notesText(notes))
	}
}

func TestScanHybridGateway(t *testing.T) {
	f := &fake{accept: []uint16{14, 20, 31, 35}, addke: []uint16{36, 37}}
	as, _ := scan(t, f, fastOpt())
	m := byAlg(as)
	for _, w := range []string{"ECDH-P384+ML-KEM-768", "ECDH-P384+ML-KEM-1024", "ECDH-P384", "X25519", "DH-2048", "ML-KEM-512"} {
		if _, ok := m[w]; !ok {
			t.Fatalf("missing %s in %v", w, keys(m))
		}
	}
	h := m["ECDH-P384+ML-KEM-1024"]
	if h.Attributes["role"] != RoleHybrid || h.Attributes["addke1"] != "ML-KEM-1024" || h.Attributes["base_group"] != "ECDH-P384" || h.Attributes["ike_group"] != "20" {
		t.Errorf("hybrid attributes: %v", h.Attributes)
	}
	s := as[0]
	if s.Algorithm != "ECDH-P384+ML-KEM-1024" || s.Attributes["pq_supported"] != "true" ||
		s.Attributes["pq_groups_supported"] != "ML-KEM-512,ECDH-P384+ML-KEM-768,ECDH-P384+ML-KEM-1024" {
		t.Errorf("summary: %s %v", s.Algorithm, s.Attributes)
	}
}

func TestScanHybridOnlyOneKEM(t *testing.T) {
	f := &fake{accept: []uint16{19}, addke: []uint16{36}}
	as, _ := scan(t, f, fastOpt())
	m := byAlg(as)
	if _, ok := m["ECDH-P256+ML-KEM-768"]; !ok || len(as) != 2 {
		t.Fatalf("got %v", keys(m))
	}
}

func TestScanADDKEIgnoredIsNotHybrid(t *testing.T) {
	f := &fake{accept: []uint16{20}, ignoreKE: true}
	as, notes := scan(t, f, fastOpt())
	if len(as) != 1 || as[0].Attributes["pq_supported"] != "false" {
		t.Fatalf("assets: %v", keys(byAlg(as)))
	}
	if !strings.Contains(notesText(notes), "did not select the additional key exchange") {
		t.Errorf("notes: %s", notesText(notes))
	}
}

func TestScanInvalidKEPayload(t *testing.T) {
	// Group 14 is redirected to 20 (accepted); 19 is redirected to 21,
	// which the gateway then does not answer.
	f := &fake{accept: []uint16{20}, redirect: map[uint16]uint16{14: 20, 19: 21}, silentOn: []uint16{21}}
	as, notes := scan(t, f, fastOpt())
	m := byAlg(as)
	if a := m["ECDH-P384"]; a.Attributes["role"] != RoleAccepted || a.Attributes["responder_preferred"] != "true" {
		t.Errorf("P-384: %v", a.Attributes)
	}
	a, ok := m["ECDH-P521"]
	if !ok || a.Attributes["role"] != RoleResponderPreferred || a.Confidence != asset.ConfidenceMedium ||
		!strings.Contains(a.Attributes["preferred_over"], "ecp256") {
		t.Errorf("P-521 responder-preferred asset: %+v", a)
	}
	if _, ok := m["DH-2048"]; ok {
		t.Error("a redirected group is not accepted")
	}
	if !strings.Contains(notesText(notes), "no answer for groups 21 (ecp521)") {
		t.Errorf("notes: %s", notesText(notes))
	}
	if f.seen[21] != 2 {
		t.Errorf("silent group must be tried twice (one retry), got %d", f.seen[21])
	}
}

func TestScanCookie(t *testing.T) {
	f := &fake{accept: []uint16{20}, cookie: true}
	opt := fastOpt()
	opt.Groups = []uint16{20, 14}
	opt.NoHybrid = true
	as, notes := scan(t, f, opt)
	if len(as) != 1 || as[0].Algorithm != "ECDH-P384" {
		t.Fatalf("assets: %v", keys(byAlg(as)))
	}
	if len(f.requests) != 4 {
		t.Errorf("want 2 requests per group (one resend with the cookie), got %d", len(f.requests))
	}
	// The resend must be the same message apart from the cookie.
	a, b := f.requests[0], f.requests[1]
	if a.SPIi != b.SPIi || !slices.EqualFunc(a.Payloads, b.Payloads[1:], func(x, y payload) bool { return x.Type == y.Type && bytes.Equal(x.Body, y.Body) }) {
		t.Error("resend with cookie changed the request")
	}
	if !strings.Contains(notesText(notes), "COOKIE") {
		t.Errorf("notes: %s", notesText(notes))
	}
}

func TestScanCookieLoopStopsAfterOneResend(t *testing.T) {
	f := &fake{accept: []uint16{20}, cookie: true, cookieBad: true}
	opt := fastOpt()
	opt.Groups = []uint16{20}
	as, notes := scan(t, f, opt)
	if len(as) != 0 || len(f.requests) != 2 {
		t.Fatalf("assets %d, requests %d", len(as), len(f.requests))
	}
	if !strings.Contains(notesText(notes), "COOKIE again") {
		t.Errorf("notes: %s", notesText(notes))
	}
}

func TestScanRetryOnce(t *testing.T) {
	f := &fake{accept: []uint16{14}, dropFirst: []uint16{14}}
	opt := fastOpt()
	opt.Groups = []uint16{14}
	opt.NoHybrid = true
	as, _ := scan(t, f, opt)
	if len(as) != 1 || len(f.requests) != 2 {
		t.Fatalf("assets %d, requests %d", len(as), len(f.requests))
	}
	if f.requests[0].SPIi != f.requests[1].SPIi {
		t.Error("a retry must repeat the same request")
	}
}

func TestScanSilentHostGivesUp(t *testing.T) {
	f := &fake{silentOn: DefaultGroups}
	opt := fastOpt()
	start := time.Now()
	as, notes := scan(t, f, opt)
	el := time.Since(start)
	if len(as) != 0 {
		t.Fatal("no assets expected")
	}
	// DefaultMaxSilent groups, each sent twice, each waiting one timeout.
	if want := DefaultMaxSilent * 2; len(f.requests) != want {
		t.Errorf("requests: got %d want %d", len(f.requests), want)
	}
	if max := time.Duration(DefaultMaxSilent*2)*opt.Timeout + time.Second; el > max {
		t.Errorf("silent host took %v, limit %v", el, max)
	}
	if !strings.Contains(notesText(notes), "no IKEv2 answer") || !strings.Contains(notesText(notes), "Nothing can be said") {
		t.Errorf("notes: %s", notesText(notes))
	}
}

func TestScanClosedPort(t *testing.T) {
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := itoa(c.LocalAddr().(*net.UDPAddr).Port)
	c.Close()
	as, notes, err := Scan(context.Background(), "127.0.0.1", port, fastOpt())
	if err != nil || len(as) != 0 || len(notes) == 0 {
		t.Fatalf("assets %d notes %d err %v", len(as), len(notes), err)
	}
}

func TestScanNothingAccepted(t *testing.T) {
	f := &fake{}
	as, notes := scan(t, f, fastOpt())
	if len(as) != 0 || !strings.Contains(notesText(notes), "accepted none") {
		t.Fatalf("assets %d, notes: %s", len(as), notesText(notes))
	}
	if len(f.requests) != len(DefaultGroups) {
		t.Errorf("requests: %d", len(f.requests))
	}
}

func TestScanInconclusiveError(t *testing.T) {
	f := &fake{accept: []uint16{14}, syntaxOn: []uint16{22}}
	opt := fastOpt()
	opt.Groups = []uint16{14, 22}
	opt.NoHybrid = true
	as, notes := scan(t, f, opt)
	if len(as) != 1 || strings.Contains(as[0].Attributes["groups_rejected"], "DH-1024-160") {
		t.Fatalf("an error other than NO_PROPOSAL_CHOSEN must not count as rejected: %v", as[0].Attributes)
	}
	if !strings.Contains(notesText(notes), "INVALID_SYNTAX") {
		t.Errorf("notes: %s", notesText(notes))
	}
}

func TestScanIKEv1Only(t *testing.T) {
	f := &fake{ikev1: true}
	opt := fastOpt()
	opt.Groups = []uint16{14}
	as, notes := scan(t, f, opt)
	if len(as) != 0 || !strings.Contains(notesText(notes), "IKE major version 1") {
		t.Fatalf("notes: %s", notesText(notes))
	}
}

func TestScanPort4500Marker(t *testing.T) {
	// The marker is keyed on port 4500, which a test cannot bind reliably,
	// so drive the prober directly against a marker-speaking responder.
	f := &fake{accept: []uint16{20}, marker: true}
	host, port := newFake(t, f)
	conn, err := net.Dial("udp", net.JoinHostPort(host, port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	p := &prober{conn: conn, marker: true, opt: fastOpt()}
	p.local, _ = conn.LocalAddr().(*net.UDPAddr)
	p.remote, _ = conn.RemoteAddr().(*net.UDPAddr)
	g, _ := LookupGroup(20)
	r, err := p.probe(context.Background(), g, nil)
	if err != nil || r.outcome != outAccepted {
		t.Fatalf("outcome %v err %v", r.outcome, err)
	}
	f.check(t)
}

func TestScanLargeMLKEMOptIn(t *testing.T) {
	f := &fake{accept: []uint16{36, 37}}
	opt := fastOpt()
	opt.LargeMLKEMInit = true
	as, _ := scan(t, f, opt)
	m := byAlg(as)
	if _, ok := m["ML-KEM-1024"]; !ok || len(as) != 2 || as[0].Algorithm != "ML-KEM-1024" || as[0].Attributes["pq_supported"] != "true" {
		t.Fatalf("got %v", keys(m))
	}
	if f.seen[36] != 1 || f.seen[37] != 1 {
		t.Error("ML-KEM-768/1024 must be offered once each")
	}
}

func TestDefaultDoesNotOfferLargeMLKEMAlone(t *testing.T) {
	if slices.Contains(DefaultGroups, 36) || slices.Contains(DefaultGroups, 37) {
		t.Fatal("ML-KEM-768/1024 must not be offered alone in IKE_SA_INIT by default")
	}
}

// Timing: requests are spaced by at least Delay, including retries, cookie
// resends and the hybrid pass.
func TestScanSpacing(t *testing.T) {
	f := &fake{accept: []uint16{20}, addke: []uint16{36}, cookie: true, dropFirst: []uint16{14}}
	opt := fastOpt()
	opt.Delay = 40 * time.Millisecond
	opt.Groups = []uint16{14, 20, 19}
	scan(t, f, opt)
	if len(f.times) < 8 {
		t.Fatalf("expected at least 8 requests, got %d", len(f.times))
	}
	for i := 1; i < len(f.times); i++ {
		// Allow a little scheduling jitter on the receiving side.
		if gap := f.times[i].Sub(f.times[i-1]); gap < opt.Delay-10*time.Millisecond {
			t.Errorf("requests %d and %d are %v apart, want at least %v", i-1, i, gap, opt.Delay)
		}
	}
}

func TestDefaultsAreGentle(t *testing.T) {
	var o Options
	if o.delay() != 500*time.Millisecond || o.timeout() != 2*time.Second || MaxRetries != 1 {
		t.Fatalf("defaults changed: delay %v timeout %v retries %d", o.delay(), o.timeout(), MaxRetries)
	}
}

func TestScanContextCancel(t *testing.T) {
	f := &fake{silentOn: DefaultGroups}
	host, port := newFake(t, f)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, _, err := Scan(ctx, host, port, Options{Timeout: 5 * time.Second})
	if err == nil {
		t.Fatal("want a context error")
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Errorf("cancel took %v", el)
	}
}

func TestScanBadInput(t *testing.T) {
	if _, _, err := Scan(context.Background(), "", "500", Options{}); err == nil {
		t.Error("empty host")
	}
	if _, _, err := Scan(context.Background(), "127.0.0.1", "ike", Options{}); err == nil {
		t.Error("bad port")
	}
}

func md5sum(s string) []byte { h := md5.Sum([]byte(s)); return h[:] }

func keys(m map[string]asset.CryptoAsset) []string {
	var k []string
	for s := range m {
		k = append(k, s)
	}
	slices.Sort(k)
	return k
}

func TestVendorName(t *testing.T) {
	ms, _ := hex.DecodeString("1e2b516905991c7d7c96fcbfb587e46100000009")
	cases := []struct {
		id    []byte
		want  string
		known bool
	}{
		{md5sum("strongSwan"), "strongSwan", true},
		{ms, "Microsoft Windows", true},
		{md5sum("MS NT5 ISAKMPOAKLEY"), "Microsoft Windows", true},
		{[]byte("FLEXVPN-SUPPORTED"), "Cisco", true},
		{[]byte("CISCO(COPYRIGHT)&Copyright (c) 2009 Cisco Systems, Inc."), "Cisco", true},
		{[]byte("some product"), "text:some product", false},
		{[]byte{1, 2, 3}, "hex:010203", false},
		{[]byte("bad\x1b[31mtext"), "hex:6261641b5b33316d74657874", false},
	}
	for _, c := range cases {
		got, known := vendorName(c.id)
		if got != c.want || known != c.known {
			t.Errorf("vendorName(%x) = %q, %v; want %q, %v", c.id, got, known, c.want, c.known)
		}
	}
}
