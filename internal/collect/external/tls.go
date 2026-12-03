package external

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"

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
func (s *Scanner) handshake(ctx context.Context, host, port string, groups []tls.CurveID, maxVersion uint16) (*tls.ConnectionState, error) {
	cfg := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true, // inventory, not trust: the chain is verified separately
		MinVersion:         tls.VersionTLS10,
		MaxVersion:         maxVersion,
		CurvePreferences:   groups,
		CipherSuites:       allCipherSuites(),
	}
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: s.Timeout}, Config: cfg}
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	st := conn.(*tls.Conn).ConnectionState()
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
	Location string
	Host     string
	Exposure asset.Exposure
}

func (s *Scanner) probeTLS(ctx context.Context, host, port string) (*TLSResult, error) {
	all := append(append([]tls.CurveID{}, pqGroups...), classicalGroups...)
	def, err := s.handshake(ctx, host, port, all, 0)
	if err != nil {
		return nil, err
	}
	r := &TLSResult{Default: def, Location: net.JoinHostPort(host, port), Host: host}
	accepted := map[tls.CurveID]bool{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, g := range all {
		wg.Add(1)
		go func(g tls.CurveID) {
			defer wg.Done()
			if st, err := s.handshake(ctx, host, port, []tls.CurveID{g}, 0); err == nil && st.CurveID == g {
				mu.Lock()
				accepted[g] = true
				mu.Unlock()
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		if st, err := s.handshake(ctx, host, port, nil, tls.VersionTLS11); err == nil {
			r.OldTLS = st
		}
	}()
	wg.Wait()
	for _, g := range all {
		if accepted[g] {
			r.Accepted = append(r.Accepted, g)
		}
	}
	return r, nil
}

func (s *Scanner) scanTLS(ctx context.Context, host, port string, exp asset.Exposure, emit func(asset.CryptoAsset)) error {
	r, err := s.probeTLS(ctx, host, port)
	if err != nil {
		return fmt.Errorf("tls %s: %w", net.JoinHostPort(host, port), err)
	}
	r.Exposure = exp
	product := s.serverProduct(ctx, host, port)
	for _, a := range TLSAssets(r) {
		if a.Product == "" && product != "" {
			a.Product = product
		}
		emit(a)
	}
	return nil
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

// TLSAssets turns probe results into assets. It is pure, so it is unit-tested.
func TLSAssets(r *TLSResult) []asset.CryptoAsset {
	var out []asset.CryptoAsset
	def := r.Default
	loc := r.Location
	negAlg, negBits := kexOf(def)

	var pqAccepted, classicalAccepted []string
	for _, g := range r.Accepted {
		if isPQ(g) {
			pqAccepted = append(pqAccepted, GroupName(g))
		} else {
			classicalAccepted = append(classicalAccepted, GroupName(g))
		}
	}
	attrs := map[string]string{
		"role":            "negotiated",
		"tls_version":     tls.VersionName(def.Version),
		"cipher_suite":    tls.CipherSuiteName(def.CipherSuite),
		"pq_supported":    fmt.Sprint(len(pqAccepted) > 0),
		"groups_accepted": strings.Join(append(append([]string{}, pqAccepted...), classicalAccepted...), ","),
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

	// Protocol version: below TLS 1.3 there is no post-quantum key exchange.
	versions := []*tls.ConnectionState{def}
	if r.OldTLS != nil {
		versions = append(versions, r.OldTLS)
	}
	for i, st := range versions {
		if st.Version == tls.VersionTLS13 {
			continue
		}
		obs := fmt.Sprintf("The highest version the server negotiated is %s.", tls.VersionName(st.Version))
		if i > 0 {
			obs = fmt.Sprintf("The server still accepts %s from clients that offer nothing newer.", tls.VersionName(st.Version))
		}
		a := asset.CryptoAsset{
			Source: asset.SourceExternal, Location: loc, Usage: asset.UsageProtocol,
			Algorithm: ProtocolName(st.Version), Exposure: r.Exposure, Confidence: asset.ConfidenceHigh,
			Evidence:   asset.Evidence{Observed: obs},
			Attributes: map[string]string{"cipher_suite": tls.CipherSuiteName(st.CipherSuite)},
		}
		a.Finalize()
		out = append(out, a)
	}

	return append(out, ChainAssets(r.Host, loc, def.PeerCertificates, r.Exposure)...)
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
