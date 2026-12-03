package external

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strings"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

// Groups a current client offers, PQ hybrids first.
var (
	pqGroups        = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}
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
	return id == tls.MLKEM1024
}

// handshake does one TLS handshake and returns the connection state. It never
// sends application data.
func (s *Scanner) handshake(ctx context.Context, host, port string, groups []tls.CurveID) (*tls.ConnectionState, error) {
	cfg := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true, // inventory, not trust: we verify the chain separately below
		MinVersion:         tls.VersionTLS10,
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
		// Static RSA key transport: the server's certificate key encrypts the secret.
		return asset.FromPublicKey(st.PeerCertificates[0].PublicKey)
	}
	return "unknown", 0
}

func (s *Scanner) scanTLS(ctx context.Context, host, port string, exp asset.Exposure, emit func(asset.CryptoAsset)) error {
	loc := net.JoinHostPort(host, port)

	// 1. A current client: offers PQ hybrids and classical groups.
	def, err := s.handshake(ctx, host, port, append(append([]tls.CurveID{}, pqGroups...), classicalGroups...))
	if err != nil {
		return fmt.Errorf("tls %s: %w", loc, err)
	}
	// 2. PQ-only client: does the server support a hybrid at all?
	var pqSupported []string
	for _, g := range pqGroups {
		if st, err := s.handshake(ctx, host, port, []tls.CurveID{g}); err == nil && st.CurveID == g {
			pqSupported = append(pqSupported, GroupName(g))
		}
	}
	// 3. Classical-only client: what do clients without PQ get?
	classic, classicErr := s.handshake(ctx, host, port, classicalGroups)

	negAlg, negBits := kexOf(def)
	attrs := map[string]string{
		"role":         "negotiated",
		"tls_version":  tls.VersionName(def.Version),
		"cipher_suite": tls.CipherSuiteName(def.CipherSuite),
		"pq_supported": fmt.Sprint(len(pqSupported) > 0),
	}
	if len(pqSupported) > 0 {
		attrs["pq_groups_supported"] = strings.Join(pqSupported, ",")
	}
	observed := fmt.Sprintf("A client offering %s negotiated %s (%s).",
		groupList(append(append([]tls.CurveID{}, pqGroups...), classicalGroups...)), negAlg, tls.VersionName(def.Version))
	if len(pqSupported) > 0 && !isPQ(def.CurveID) {
		attrs["pq_supported_not_negotiated"] = "true"
		observed += fmt.Sprintf(" The server supports %s when it is the only group offered, but chose classical %s when both were offered.",
			strings.Join(pqSupported, ", "), negAlg)
	}
	if len(pqSupported) == 0 {
		observed += " No hybrid post-quantum group was accepted."
	}
	ka := asset.CryptoAsset{
		Source: asset.SourceExternal, Location: loc, Usage: asset.UsageKeyExchange,
		Algorithm: negAlg, KeyBits: negBits, Exposure: exp, Confidence: asset.ConfidenceHigh,
		Evidence: asset.Evidence{Observed: observed}, Attributes: attrs,
	}
	ka.Finalize()
	emit(ka)

	if classicErr == nil && isPQ(def.CurveID) {
		alg, bits := kexOf(classic)
		ca := asset.CryptoAsset{
			Source: asset.SourceExternal, Location: loc, Usage: asset.UsageKeyExchange,
			Algorithm: alg, KeyBits: bits, Exposure: exp, Confidence: asset.ConfidenceHigh,
			Evidence: asset.Evidence{Observed: fmt.Sprintf("Clients that do not offer a post-quantum group still negotiate classical %s (%s).",
				alg, tls.VersionName(classic.Version))},
			Attributes: map[string]string{"role": "classical-fallback", "tls_version": tls.VersionName(classic.Version)},
		}
		ca.Finalize()
		emit(ca)
	}

	s.emitChain(host, loc, def.PeerCertificates, exp, emit)
	return nil
}

func groupList(ids []tls.CurveID) string {
	var n []string
	for _, id := range ids {
		n = append(n, GroupName(id))
	}
	return strings.Join(n, ", ")
}

// emitChain reports every certificate the server sent: its key algorithm and
// size, its signature algorithm, and its public key fingerprint.
func (s *Scanner) emitChain(host, loc string, chain []*x509.Certificate, exp asset.Exposure, emit func(asset.CryptoAsset)) {
	verifyErr := ""
	if len(chain) > 0 {
		inter := x509.NewCertPool()
		for _, c := range chain[1:] {
			inter.AddCert(c)
		}
		if _, err := chain[0].Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter}); err != nil {
			verifyErr = err.Error()
		}
	}
	for i, c := range chain {
		alg, bits := asset.FromPublicKey(c.PublicKey)
		fp := asset.Fingerprint(c.RawSubjectPublicKeyInfo)
		pos := "leaf"
		location := loc
		if i > 0 {
			pos = "intermediate"
			if c.Subject.String() == c.Issuer.String() {
				pos = "root"
			}
			// CA certificates are shared across hosts: key them by fingerprint
			// so each appears once.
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
		if i == 0 && verifyErr != "" {
			attrs["chain_verification_error"] = verifyErr
		}
		a := asset.CryptoAsset{
			Source: asset.SourceExternal, Location: location, Usage: asset.UsageCertificate,
			Algorithm: alg, KeyBits: bits, Exposure: exp, Confidence: asset.ConfidenceHigh,
			Fingerprint: fp, Attributes: attrs,
			Evidence: asset.Evidence{Observed: fmt.Sprintf("%s certificate %q has a %s key, signed with %s, expires %s.",
				pos, c.Subject.CommonName, alg, c.SignatureAlgorithm, c.NotAfter.UTC().Format("2006-01-02"))},
		}
		a.Finalize()
		emit(a)
	}
}
