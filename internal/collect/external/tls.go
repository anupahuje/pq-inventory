package external

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

// Groups probed one at a time. PQ hybrids first.
var (
	pqGroups        = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024}
	classicalGroups = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
)

// GroupName maps a TLS group to the canonical algorithm name.
func GroupName(id tls.CurveID) string {
	switch id {
	case tls.X25519MLKEM768:
		return asset.X25519MLKEM768
	case tls.SecP256r1MLKEM768:
		return asset.SecP256r1MLKEM768
	case tls.SecP384r1MLKEM1024:
		return asset.SecP384r1MLKEM1024
	case tls.MLKEM1024:
		return "ML-KEM-1024"
	case tls.X25519:
		return asset.X25519
	case tls.CurveP256:
		return asset.ECDHP256
	case tls.CurveP384:
		return asset.ECDHP384
	case tls.CurveP521:
		return asset.ECDHP521
	}
	return asset.Normalize(id.String(), 0)
}

func isPQ(id tls.CurveID) bool {
	for _, g := range pqGroups {
		if g == id {
			return true
		}
	}
	return false
}

// ProtocolName maps a TLS version to the canonical protocol name.
func ProtocolName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS-1.3"
	case tls.VersionTLS12:
		return "TLS-1.2"
	case tls.VersionTLS11:
		return "TLS-1.1"
	case tls.VersionTLS10:
		return "TLS-1.0"
	}
	return fmt.Sprintf("TLS-0x%04x", v)
}

// handshake does one TLS handshake and returns the connection state. It
// sends no application data.
func (s *Scanner) handshake(ctx context.Context, ep endpoint, groups []tls.CurveID, maxVersion uint16) (*tls.ConnectionState, error) {
	cfg := &tls.Config{
		ServerName:         ep.serverName(),
		InsecureSkipVerify: true, // inventory, not trust: the chain is verified separately
		MinVersion:         tls.VersionTLS10,
		MaxVersion:         maxVersion,
		CurvePreferences:   groups,
		CipherSuites:       allCipherSuites(),
	}
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	raw, err := s.dial(ctx, ep.addr())
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(s.Timeout))
	conn := tls.Client(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	st := conn.ConnectionState()
	return &st, nil
}

func allCipherSuites() []uint16 {
	var ids []uint16
	for _, c := range tls.CipherSuites() {
		ids = append(ids, c.ID)
	}
	for _, c := range tls.InsecureCipherSuites() {
		ids = append(ids, c.ID)
	}
	return ids
}

// kexOf names the key exchange of a completed handshake.
func kexOf(st *tls.ConnectionState) (alg string, bits int) {
	if st.CurveID != 0 {
		return GroupName(st.CurveID), 0
	}
	name := tls.CipherSuiteName(st.CipherSuite)
	if strings.HasPrefix(name, "TLS_RSA_") && len(st.PeerCertificates) > 0 {
		// Static RSA key transport: the certificate key protects the secret.
		return asset.FromPublicKey(st.PeerCertificates[0].PublicKey)
	}
	return "unknown", 0
}

// TLSResult is what the probes observed for one endpoint.
type TLSResult struct {
	Default  *tls.ConnectionState // a current client offering PQ and classical groups
	Accepted []tls.CurveID        // groups accepted when offered alone
	OldTLS   *tls.ConnectionState // handshake with TLS 1.1 as the maximum, if it worked
	TLS12    *TLS12Result         // hand-built TLS 1.2 probes; nil when not run
	Location string
	Host     string // name the certificate is verified against
	SNI      string // set when the endpoint was dialled by IP with a server name
	Exposure asset.Exposure
}

func (s *Scanner) probeTLS(ctx context.Context, ep endpoint) (*TLSResult, error) {
	all := append(append([]tls.CurveID{}, pqGroups...), classicalGroups...)
	def, err := s.handshake(ctx, ep, all, 0)
	if err != nil {
		return nil, err
	}
	r := &TLSResult{Default: def, Location: ep.addr(), Host: ep.serverName(), SNI: ep.SNI}
	accepted := map[tls.CurveID]bool{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, g := range all {
		wg.Add(1)
		go func(g tls.CurveID) {
			defer wg.Done()
			if st, err := s.handshake(ctx, ep, []tls.CurveID{g}, 0); err == nil && st.CurveID == g {
				mu.Lock()
				accepted[g] = true
				mu.Unlock()
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		if st, err := s.handshake(ctx, ep, nil, tls.VersionTLS11); err == nil {
			r.OldTLS = st
		}
	}()
	wg.Wait()
	for _, g := range all {
		if accepted[g] {
			r.Accepted = append(r.Accepted, g)
		}
	}
	if s.TLS12 {
		// One handshake at a time: cipher suite enumeration is the longest
		// part of the probe and should not arrive as a burst.
		r.TLS12 = s.probeTLS12(ctx, ep)
	}
	return r, nil
}

func (s *Scanner) scanTLS(ctx context.Context, host, port string, exp asset.Exposure, emit func(asset.CryptoAsset)) error {
	return s.scanTLSEndpoint(ctx, endpoint{Host: host, Port: port}, exp, emit)
}

func (s *Scanner) scanTLSEndpoint(ctx context.Context, ep endpoint, exp asset.Exposure, emit func(asset.CryptoAsset)) error {
	r, err := s.probeTLS(ctx, ep)
	if err != nil {
		// Go's stack could not handshake. If the server answered at all
		// (an alert, not a dead port), see whether it speaks TLS 1.2 with
		// suites Go lacks.
		var opErr *net.OpError
		if !s.TLS12 || errors.As(err, &opErr) && opErr.Op == "dial" {
			return fmt.Errorf("tls %s: %w", ep.addr(), err)
		}
		t := s.probeTLS12(ctx, ep)
		if !t.Supported {
			return fmt.Errorf("tls %s: %w", ep.addr(), err)
		}
		r = &TLSResult{TLS12: t, Location: ep.addr(), Host: ep.serverName(), SNI: ep.SNI}
	}
	r.Exposure = exp
	product := ""
	if ep.SNI == "" {
		product = s.serverProduct(ctx, ep.Host, ep.Port)
	}
	managed := ManagedTLS(r.Host, product)
	for _, a := range TLSAssets(r) {
		if a.Product == "" && product != "" {
			a.Product = product
		}
		if managed != "" && !strings.HasPrefix(a.Location, "ca:") {
			if a.Attributes == nil {
				a.Attributes = map[string]string{}
			}
			a.Attributes["tls_managed_by"] = managed
		}
		emit(a)
	}
	return nil
}

// managedHosts are platform hostnames whose TLS the platform terminates:
// customers cannot choose key exchange groups, versions or the certificate.
var managedHosts = []struct{ suffix, name string }{
	{".run.app", "Google Cloud Run"},
	{".appspot.com", "Google App Engine"},
	{".cloudfunctions.net", "Google Cloud Functions"},
	{".web.app", "Firebase Hosting"},
	{".firebaseapp.com", "Firebase Hosting"},
	{".vercel.app", "Vercel"},
	{".netlify.app", "Netlify"},
	{".github.io", "GitHub Pages"},
	{".pages.dev", "Cloudflare Pages"},
}

// ManagedTLS names the platform that terminates TLS for host, from the
// host name or the Server header, or returns "" when the owner controls it.
func ManagedTLS(host, product string) string {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	for _, m := range managedHosts {
		if strings.HasSuffix(h, m.suffix) {
			return m.name
		}
	}
	p := strings.ToLower(product)
	switch {
	case strings.Contains(p, "vercel"):
		return "Vercel"
	case strings.Contains(p, "netlify"):
		return "Netlify"
	case p == "github.com":
		return "GitHub Pages"
	}
	return ""
}

// serverProduct makes one HEAD request to / and returns the Server header
// (plus X-Powered-By), which is how a TLS endpoint names its software.
// It returns "" when the server says nothing.
func (s *Scanner) serverProduct(ctx context.Context, host, port string) string {
	if s.HTTP == nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, "https://"+net.JoinHostPort(host, port)+"/", nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "pq-inventory")
	resp, err := s.HTTP.Do(req)
	if err != nil {
		return ""
	}
	resp.Body.Close()
	return ProductFromHeaders(resp.Header)
}

// ProductFromHeaders builds a product string from response headers.
func ProductFromHeaders(h http.Header) string {
	clean := func(v string) string {
		v = strings.TrimSpace(v)
		if len(v) > 80 {
			v = v[:80]
		}
		return strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, v)
	}
	parts := []string{}
	if v := clean(h.Get("Server")); v != "" {
		parts = append(parts, v)
	}
	if v := clean(h.Get("X-Powered-By")); v != "" {
		parts = append(parts, v)
	}
	return strings.Join(parts, ", ")
}

// endpointFacts are the attributes every asset of one TLS endpoint shares:
// which protocol versions it accepts, its TLS 1.2 cipher suites and whether
// that TLS 1.2 configuration keeps to CNSA 1.0 (see CNSA1TLS12).
func endpointFacts(r *TLSResult) map[string]string {
	def := r.Default
	if def == nil {
		// Only the hand-built TLS 1.2 probes got an answer.
		def = &tls.ConnectionState{Version: tls.VersionTLS12}
	}
	t12 := r.TLS12
	tls12 := def.Version == tls.VersionTLS12 || t12 != nil && t12.Supported
	m := map[string]string{
		"tls13_supported":          fmt.Sprint(def.Version == tls.VersionTLS13),
		"tls12_supported":          fmt.Sprint(tls12),
		"tls11_or_lower_supported": fmt.Sprint(def.Version < tls.VersionTLS12 || r.OldTLS != nil && r.OldTLS.Version < tls.VersionTLS12),
		"cnsa1_tls12_compliant":    "n/a",
	}
	if !tls12 {
		return m
	}
	if t12 == nil || !t12.Supported {
		// TLS 1.2 was negotiated by the Go client but not enumerated.
		m["tls12_cipher_suites"] = tls.CipherSuiteName(def.CipherSuite)
		m["cnsa1_tls12_compliant"] = "false"
		m["cnsa1_tls12_issues"] = "cipher suite list is incomplete"
		return m
	}
	m["tls12_cipher_suites"] = strings.Join(t12.SuiteNames(), ",")
	if len(t12.Groups) > 0 {
		names := make([]string, len(t12.Groups))
		for i, g := range t12.Groups {
			names[i] = tls12GroupName(g)
		}
		m["tls12_groups_accepted"] = strings.Join(names, ",")
	}
	if d := t12.DHE; d != nil {
		m["tls12_dhe"] = fmt.Sprintf("DH-%d %s", d.Bits, d.Named)
	}
	var leaf *x509.Certificate
	if len(def.PeerCertificates) > 0 {
		leaf = def.PeerCertificates[0]
	}
	ok, issues := CNSA1TLS12(t12, leaf)
	m["cnsa1_tls12_compliant"] = fmt.Sprint(ok)
	if !ok {
		m["cnsa1_tls12_issues"] = strings.Join(issues, "; ")
	}
	return m
}

// TLSAssets turns probe results into assets. It is pure, so it is unit-tested.
func TLSAssets(r *TLSResult) []asset.CryptoAsset {
	if r.Default == nil {
		return tls12OnlyAssets(r)
	}
	var out []asset.CryptoAsset
	def := r.Default
	loc := r.Location
	negAlg, negBits := kexOf(def)
	facts := endpointFacts(r)
	withFacts := func(m map[string]string) map[string]string {
		for k, v := range facts {
			m[k] = v
		}
		return m
	}

	var pqAccepted, classicalAccepted []string
	for _, g := range r.Accepted {
		if isPQ(g) {
			pqAccepted = append(pqAccepted, GroupName(g))
		} else {
			classicalAccepted = append(classicalAccepted, GroupName(g))
		}
	}
	attrs := withFacts(map[string]string{
		"role":            "negotiated",
		"tls_version":     tls.VersionName(def.Version),
		"cipher_suite":    tls.CipherSuiteName(def.CipherSuite),
		"pq_supported":    fmt.Sprint(len(pqAccepted) > 0),
		"groups_accepted": strings.Join(append(append([]string{}, pqAccepted...), classicalAccepted...), ","),
	})
	if r.SNI != "" {
		attrs["sni"] = r.SNI
	}
	if len(pqAccepted) > 0 {
		attrs["pq_groups_supported"] = strings.Join(pqAccepted, ",")
	}
	observed := fmt.Sprintf("A current client offering post-quantum and classical groups negotiated %s over %s.", negAlg, tls.VersionName(def.Version))
	if len(pqAccepted) > 0 && !isPQ(def.CurveID) {
		attrs["pq_supported_not_negotiated"] = "true"
		observed += fmt.Sprintf(" The server accepts %s when offered alone, but chose classical %s when both were offered: its group preference puts classical first.",
			strings.Join(pqAccepted, ", "), negAlg)
	} else if len(pqAccepted) == 0 {
		observed += " No post-quantum group was accepted."
	}
	ka := asset.CryptoAsset{
		Source: asset.SourceExternal, Location: loc, Usage: asset.UsageKeyExchange,
		Algorithm: negAlg, KeyBits: negBits, Exposure: r.Exposure, Confidence: asset.ConfidenceHigh,
		Evidence: asset.Evidence{Observed: observed}, Attributes: attrs,
	}
	ka.Finalize()
	out = append(out, ka)

	// Every other accepted group: clients without PQ support can still use
	// it. The advisory says to remove the weaker ones (PP-26-4956 p.2).
	for _, g := range r.Accepted {
		name := GroupName(g)
		if name == negAlg || (isPQ(g) && isPQ(def.CurveID)) {
			continue
		}
		role := "accepted"
		if isPQ(g) {
			role = "accepted-not-preferred"
		}
		a := asset.CryptoAsset{
			Source: asset.SourceExternal, Location: loc, Usage: asset.UsageKeyExchange,
			Algorithm: name, Exposure: r.Exposure, Confidence: asset.ConfidenceMedium,
			Evidence:   asset.Evidence{Observed: fmt.Sprintf("The server accepts %s when a client offers only that group.", name)},
			Attributes: map[string]string{"role": role, "groups_accepted": attrs["groups_accepted"]},
		}
		a.Finalize()
		out = append(out, a)
	}

	// Finite-field DHE at TLS 1.2, which the Go handshakes above cannot see.
	if r.TLS12 != nil && r.TLS12.DHE != nil {
		out = append(out, DHEAsset(loc, r.TLS12.DHE, r.Exposure))
	}

	// One summary per endpoint: the highest protocol version, with every
	// endpoint fact. Below TLS 1.3 this is also the protocol finding, since
	// there is no post-quantum key exchange there.
	sum := withFacts(map[string]string{
		"system_type":      asset.SystemTLS,
		"role":             "endpoint-summary",
		"tls_version":      tls.VersionName(def.Version),
		"cipher_suite":     tls.CipherSuiteName(def.CipherSuite),
		"negotiated_group": negAlg,
		"groups_accepted":  attrs["groups_accepted"],
		"pq_supported":     attrs["pq_supported"],
	})
	for _, k := range []string{"pq_groups_supported", "pq_supported_not_negotiated", "sni"} {
		if v := attrs[k]; v != "" {
			sum[k] = v
		}
	}
	if len(def.PeerCertificates) > 0 {
		sum["cert_key_algorithm"], _ = asset.FromPublicKey(def.PeerCertificates[0].PublicKey)
	}
	sumObs := fmt.Sprintf("The highest version the server negotiated is %s.", tls.VersionName(def.Version))
	if facts["tls12_supported"] == "true" {
		n := 0
		if s := facts["tls12_cipher_suites"]; s != "" {
			n = strings.Count(s, ",") + 1
		}
		switch facts["cnsa1_tls12_compliant"] {
		case "true":
			sumObs += fmt.Sprintf(" It accepts %d TLS 1.2 cipher suite(s), all within CNSA 1.0 (RFC 9151).", n)
		default:
			sumObs += fmt.Sprintf(" It accepts %d TLS 1.2 cipher suite(s); the TLS 1.2 configuration is outside CNSA 1.0 (RFC 9151): %s.", n, facts["cnsa1_tls12_issues"])
		}
	}
	sa := asset.CryptoAsset{
		Source: asset.SourceExternal, Location: loc, Usage: asset.UsageProtocol,
		Algorithm: ProtocolName(def.Version), Exposure: r.Exposure, Confidence: asset.ConfidenceHigh,
		Evidence: asset.Evidence{Observed: sumObs}, Attributes: sum,
	}
	sa.Finalize()
	out = append(out, sa)

	// Older versions the server still accepts.
	if st := r.OldTLS; st != nil && st.Version < def.Version {
		a := asset.CryptoAsset{
			Source: asset.SourceExternal, Location: loc, Usage: asset.UsageProtocol,
			Algorithm: ProtocolName(st.Version), Exposure: r.Exposure, Confidence: asset.ConfidenceHigh,
			Evidence:   asset.Evidence{Observed: fmt.Sprintf("The server still accepts %s from clients that offer nothing newer.", tls.VersionName(st.Version))},
			Attributes: withFacts(map[string]string{"role": "old-version", "cipher_suite": tls.CipherSuiteName(st.CipherSuite)}),
		}
		a.Finalize()
		out = append(out, a)
	}

	return append(out, ChainAssets(r.Host, loc, def.PeerCertificates, r.Exposure)...)
}

// tls12OnlyAssets covers an endpoint that refused every handshake Go's TLS
// stack can make but answered the hand-built TLS 1.2 probes: a server that
// only accepts suites Go lacks (finite-field DHE, CCM, ARIA, Camellia).
func tls12OnlyAssets(r *TLSResult) []asset.CryptoAsset {
	t := r.TLS12
	if t == nil || !t.Supported || len(t.Suites) == 0 {
		return nil
	}
	var out []asset.CryptoAsset
	if t.DHE != nil {
		out = append(out, DHEAsset(r.Location, t.DHE, r.Exposure))
	}
	sum := endpointFacts(r)
	sum["system_type"] = asset.SystemTLS
	sum["role"] = "endpoint-summary"
	sum["tls_version"] = "TLS 1.2"
	sum["cipher_suite"] = SuiteName(t.Suites[0])
	sum["pq_supported"] = "false"
	sum["go_handshake_failed"] = "true"
	if r.SNI != "" {
		sum["sni"] = r.SNI
	}
	switch suiteKex(t.Suites[0]) {
	case "DHE":
		if t.DHE != nil {
			sum["negotiated_group"] = fmt.Sprintf("DH-%d", t.DHE.Bits)
		}
	case "ECDHE":
		if len(t.Groups) > 0 {
			sum["negotiated_group"] = tls12GroupName(t.Groups[0])
		}
	}
	if len(t.Chain) > 0 {
		sum["cert_key_algorithm"], _ = asset.FromPublicKey(t.Chain[0].PublicKey)
	}
	obs := fmt.Sprintf("The server accepts only TLS 1.2 cipher suites that current TLS libraries no longer offer (%d found, first choice %s).", len(t.Suites), SuiteName(t.Suites[0]))
	if issues := sum["cnsa1_tls12_issues"]; issues != "" {
		obs += " The TLS 1.2 configuration is outside CNSA 1.0 (RFC 9151): " + issues + "."
	}
	a := asset.CryptoAsset{
		Source: asset.SourceExternal, Location: r.Location, Usage: asset.UsageProtocol,
		Algorithm: "TLS-1.2", Exposure: r.Exposure, Confidence: asset.ConfidenceHigh,
		Evidence: asset.Evidence{Observed: obs}, Attributes: sum,
	}
	a.Finalize()
	out = append(out, a)
	return append(out, ChainAssets(r.Host, r.Location, t.Chain, r.Exposure)...)
}

// ChainAssets reports every certificate in the chain, plus the trust root
// from the local trust store when the server did not send it: key algorithm
// and size, signature algorithm, renewal date and public key fingerprint.
func ChainAssets(host, loc string, chain []*x509.Certificate, exp asset.Exposure) []asset.CryptoAsset {
	if len(chain) == 0 {
		return nil
	}
	verifyErr := ""
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	full := chain
	if chains, err := chain[0].Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter}); err != nil {
		verifyErr = err.Error()
	} else if len(chains) > 0 {
		full = chains[0]
	}
	sent := map[string]bool{}
	for _, c := range chain {
		sent[string(c.Raw)] = true
	}
	var out []asset.CryptoAsset
	for i, c := range full {
		alg, bits := asset.FromPublicKey(c.PublicKey)
		fp := asset.Fingerprint(c.RawSubjectPublicKeyInfo)
		pos := "leaf"
		location := loc
		if i > 0 {
			pos = "intermediate"
			if c.Subject.String() == c.Issuer.String() {
				pos = "root"
			}
			// CA certificates are shared across hosts: key them by
			// fingerprint so each appears once.
			location = "ca:" + c.Subject.CommonName + " " + fp[:23]
		}
		attrs := map[string]string{
			"chain_position":      pos,
			"subject":             c.Subject.String(),
			"issuer":              c.Issuer.String(),
			"signature_algorithm": c.SignatureAlgorithm.String(),
			"not_after":           c.NotAfter.UTC().Format("2006-01-02"),
			"seen_on":             loc,
		}
		if !sent[string(c.Raw)] {
			attrs["from_trust_store"] = "true"
		}
		if i == 0 {
			if sans := leafSANs(c); len(sans) > 0 {
				attrs["sans"] = strings.Join(sans, ",")
			}
		}
		if i == 0 && verifyErr != "" {
			attrs["chain_verification_error"] = verifyErr
		}
		product := ""
		if i > 0 {
			product = "Certificate authority"
			if len(c.Subject.Organization) > 0 {
				product = c.Subject.Organization[0] + " (certificate authority)"
			}
		}
		a := asset.CryptoAsset{
			Source: asset.SourceExternal, Location: location, Usage: asset.UsageCertificate,
			Algorithm: alg, KeyBits: bits, Exposure: exp, Confidence: asset.ConfidenceHigh,
			Fingerprint: fp, Attributes: attrs, Product: product,
			Evidence: asset.Evidence{Observed: fmt.Sprintf("%s certificate %q has a %s key, is signed with %s, and expires %s.",
				pos, c.Subject.CommonName, alg, c.SignatureAlgorithm, c.NotAfter.UTC().Format("2006-01-02"))},
		}
		a.Finalize()
		out = append(out, a)
	}
	return out
}

// maxSANs caps the "sans" attribute; large shared certificates carry
// hundreds of names.
const maxSANs = 200

// leafSANs returns the DNS names of a leaf certificate, lowercased, for
// discovery of further hosts (internal/discover.SANs).
func leafSANs(c *x509.Certificate) []string {
	var out []string
	for _, n := range c.DNSNames {
		if len(out) == maxSANs {
			break
		}
		n = strings.ToLower(strings.TrimSpace(n))
		if n != "" && !strings.ContainsAny(n, ", ") {
			out = append(out, n)
		}
	}
	return out
}
