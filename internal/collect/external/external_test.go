package external

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

func tlsServer(t *testing.T, groups []tls.CurveID, maxVersion uint16) (host, port string) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = &tls.Config{CurvePreferences: groups, MaxVersion: maxVersion}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	h, p, _ := net.SplitHostPort(srv.Listener.Addr().String())
	return h, p
}

func scanOne(t *testing.T, host, port string) []asset.CryptoAsset {
	t.Helper()
	s := New()
	s.Timeout = 3 * time.Second
	var got []asset.CryptoAsset
	if err := s.scanTLS(context.Background(), host, port, asset.ExposureInternal, func(a asset.CryptoAsset) { got = append(got, a) }); err != nil {
		t.Fatal(err)
	}
	return got
}

func find(as []asset.CryptoAsset, usage asset.Usage, role string) *asset.CryptoAsset {
	for i := range as {
		if as[i].Usage == usage && (role == "" || as[i].Attributes["role"] == role) {
			return &as[i]
		}
	}
	return nil
}

func TestTLSNegotiatesHybrid(t *testing.T) {
	h, p := tlsServer(t, nil, 0) // Go default: X25519MLKEM768 preferred
	got := scanOne(t, h, p)
	neg := find(got, asset.UsageKeyExchange, "negotiated")
	if neg == nil || neg.Algorithm != asset.X25519MLKEM768 {
		t.Fatalf("want negotiated X25519MLKEM768, got %+v", neg)
	}
	if neg.Attributes["pq_supported"] != "true" {
		t.Fatal("pq_supported should be true")
	}
	if find(got, asset.UsageKeyExchange, "accepted") == nil {
		t.Fatal("classical groups the server also accepts should be listed")
	}
	sum := find(got, asset.UsageProtocol, "endpoint-summary")
	if sum == nil || sum.Algorithm != "TLS-1.3" || sum.Attributes["tls13_supported"] != "true" {
		t.Fatalf("want a TLS-1.3 endpoint summary, got %+v", sum)
	}
	for _, a := range got {
		if a.Usage == asset.UsageProtocol && a.Algorithm != "TLS-1.3" {
			t.Fatalf("TLS 1.3 server should not get an old-protocol finding: %+v", a)
		}
	}
	if c := find(got, asset.UsageCertificate, ""); c == nil || c.Fingerprint == "" {
		t.Fatal("leaf certificate with fingerprint expected")
	}
}

func TestTLSClassicalOnly(t *testing.T) {
	h, p := tlsServer(t, []tls.CurveID{tls.CurveP256}, 0)
	got := scanOne(t, h, p)
	neg := find(got, asset.UsageKeyExchange, "negotiated")
	if neg == nil || neg.Algorithm != asset.ECDHP256 || neg.Attributes["pq_supported"] != "false" {
		t.Fatalf("want classical P-256 without PQ, got %+v", neg)
	}
}

func TestTLS12IsAFinding(t *testing.T) {
	h, p := tlsServer(t, nil, tls.VersionTLS12)
	got := scanOne(t, h, p)
	pr := find(got, asset.UsageProtocol, "")
	if pr == nil || pr.Algorithm != "TLS-1.2" {
		t.Fatalf("want TLS-1.2 protocol finding, got %+v", pr)
	}
}

// A server that supports X25519MLKEM768 but prefers classical cannot be built
// with Go's server (it always prefers PQ), so this uses the pure function.
func TestSupportsPQButNegotiatesClassical(t *testing.T) {
	r := &TLSResult{
		Default:  &tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519, CipherSuite: tls.TLS_AES_128_GCM_SHA256},
		Accepted: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
		Location: "example.test:443", Host: "example.test", Exposure: asset.ExposureInternet,
	}
	got := TLSAssets(r)
	neg := find(got, asset.UsageKeyExchange, "negotiated")
	if neg == nil || neg.Algorithm != asset.X25519 || neg.Attributes["pq_supported_not_negotiated"] != "true" {
		t.Fatalf("want flagged classical negotiation, got %+v", neg)
	}
	if !strings.Contains(neg.Evidence.Observed, "X25519MLKEM768") {
		t.Fatalf("evidence should name the supported hybrid: %s", neg.Evidence.Observed)
	}
	if a := find(got, asset.UsageKeyExchange, "accepted-not-preferred"); a == nil || a.Algorithm != asset.X25519MLKEM768 {
		t.Fatal("supported hybrid should be listed as accepted-not-preferred")
	}
	if a := find(got, asset.UsageKeyExchange, "accepted"); a == nil || a.Algorithm != asset.ECDHP256 {
		t.Fatal("other classical groups should be listed")
	}
}

func kexinitPayload(kex, hostkeys string) []byte {
	p := []byte{20}
	p = append(p, make([]byte, 16)...)
	lists := []string{kex, hostkeys, "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""}
	for _, l := range lists {
		p = binary.BigEndian.AppendUint32(p, uint32(len(l)))
		p = append(p, l...)
	}
	return append(p, 0, 0, 0, 0, 0)
}

func TestParseKexInit(t *testing.T) {
	ki, err := ParseKexInitPayload(kexinitPayload("mlkem768x25519-sha256,curve25519-sha256", "ssh-ed25519,rsa-sha2-512"))
	if err != nil {
		t.Fatal(err)
	}
	if len(ki.Kex) != 2 || ki.Kex[0] != "mlkem768x25519-sha256" || ki.HostKeyAlgos[1] != "rsa-sha2-512" {
		t.Fatalf("bad parse %+v", ki)
	}
	if _, err := ParseKexInitPayload([]byte{21, 1, 2}); err == nil {
		t.Fatal("want error for non-KEXINIT")
	}
}

func TestHostKeyProbesDedupeRSA(t *testing.T) {
	got := hostKeyProbes([]string{"rsa-sha2-512", "rsa-sha2-256", "ssh-rsa", "ssh-ed25519", "ssh-ed25519-cert-v01@openssh.com"})
	if len(got) != 2 {
		t.Fatalf("want one RSA and one Ed25519 probe, got %v", got)
	}
}

// sshServer runs a minimal SSH server that never authenticates anyone.
func sshServer(t *testing.T) (host, port string, key ssh.PublicKey) {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
		t.Error("scanner attempted authentication")
		return nil, ssh.ErrNoAuth
	}}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _, _, _ = ssh.NewServerConn(c, cfg); c.Close() }()
		}
	}()
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	return h, p, signer.PublicKey()
}

func TestSSHScan(t *testing.T) {
	h, p, key := sshServer(t)
	s := New()
	s.Timeout = 3 * time.Second
	var got []asset.CryptoAsset
	if err := s.scanSSH(context.Background(), h, p, asset.ExposureInternal, func(a asset.CryptoAsset) { got = append(got, a) }); err != nil {
		t.Fatal(err)
	}
	hk := find(got, asset.UsageHostKey, "")
	if hk == nil || hk.Algorithm != asset.Ed25519 || hk.Fingerprint != ssh.FingerprintSHA256(key) {
		t.Fatalf("host key: %+v", hk)
	}
	kx := find(got, asset.UsageKeyExchange, "negotiated")
	if kx == nil || kx.Product == "" {
		t.Fatalf("kex with product expected: %+v", kx)
	}
}

func TestJWKSNeverOutputsPrivateMembers(t *testing.T) {
	const secretD = "SECRET-PRIVATE-EXPONENT-VALUE"
	keys := []json.RawMessage{
		json.RawMessage(`{"kty":"RSA","kid":"k1","alg":"RS256","use":"sig","n":"w` + strings.Repeat("A", 341) + `","e":"AQAB","d":"` + secretD + `","p":"` + secretD + `"}`),
		json.RawMessage(`{"kty":"EC","kid":"k2","crv":"P-256","alg":"ES256","x":"abc","y":"def"}`),
		json.RawMessage(`{"kty":"OKP","kid":"k3","crv":"Ed25519","x":"abc"}`),
	}
	got := JWKSAssets("https://example.test/jwks", keys, []string{"RS256"}, asset.ExposureInternet)
	if len(got) != 3 {
		t.Fatalf("want 3 assets, got %d", len(got))
	}
	if got[0].Algorithm != "RSA-2048" || got[1].Algorithm != asset.ECDSAP256 || got[2].Algorithm != asset.Ed25519 {
		t.Fatalf("algorithms: %s %s %s", got[0].Algorithm, got[1].Algorithm, got[2].Algorithm)
	}
	if got[0].Attributes["private_key_material_published"] != "d,p" {
		t.Fatalf("published private members should be flagged by name: %v", got[0].Attributes)
	}
	b, _ := json.Marshal(got)
	if strings.Contains(string(b), secretD) {
		t.Fatal("private key material leaked into output")
	}
}

func TestParseTarget(t *testing.T) {
	cases := map[string]Target{
		"example.com":            {Host: "example.com", Port: "443", TLS: true, SSH: true, JWKS: true},
		"https://example.com/":   {Host: "example.com", Port: "443", TLS: true, SSH: true, JWKS: true},
		"example.com:8443":       {Host: "example.com", Port: "8443", TLS: true},
		"ssh://example.com":      {Host: "example.com", Port: "22", SSH: true},
		"ssh://example.com:2222": {Host: "example.com", Port: "2222", SSH: true},
	}
	for in, want := range cases {
		got, err := ParseTarget(in, true, true)
		if err != nil || got != want {
			t.Errorf("ParseTarget(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	if _, err := ParseTarget("bad host", true, true); err == nil {
		t.Error("want error for invalid host")
	}
}
