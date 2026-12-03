package external

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"io"
	"math/big"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

func hexFile(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	b, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The flight in testdata was captured from OpenSSL 3.6 `s_server -tls1_2
// -cipher DHE-RSA-AES256-GCM-SHA384` with a generated 1024-bit dhparam and
// a self-signed certificate for example.test, in reply to this package's
// ClientHello.
func TestCapturedOpenSSLDHEFlight(t *testing.T) {
	f, err := readServerFlight(bytes.NewReader(hexFile(t, "openssl_dhe1024_flight.hex")), false)
	if err != nil {
		t.Fatal(err)
	}
	if f.Version != versionTLS12 || f.Suite != 0x009F {
		t.Fatalf("version %04x suite %04x", f.Version, f.Suite)
	}
	if len(f.Certs) != 1 {
		t.Fatalf("want 1 certificate, got %d", len(f.Certs))
	}
	if c, err := x509.ParseCertificate(f.Certs[0]); err != nil || c.Subject.CommonName != "example.test" {
		t.Fatalf("certificate: %v %v", c, err)
	}
	d, err := dheFromFlight(f)
	if err != nil {
		t.Fatal(err)
	}
	if d.Bits != 1024 || d.Named != "custom" {
		t.Fatalf("want 1024-bit custom group, got %+v", d)
	}
	a := DHEAsset("example.test:443", d, asset.ExposureInternet)
	if a.Algorithm != "DH-1024" || a.KeyBits != 1024 || a.Attributes["role"] != "tls12-dhe" ||
		a.Attributes["cipher_suite"] != "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384" || a.Attributes["named_group"] != "custom" {
		t.Fatalf("asset: %+v", a)
	}
	// helloOnly stops at the ServerHello.
	h, err := readServerFlight(bytes.NewReader(hexFile(t, "openssl_dhe1024_flight.hex")), true)
	if err != nil || h.Suite != 0x009F || h.KeyExchange != nil {
		t.Fatalf("helloOnly: %+v %v", h, err)
	}
}

func dhSKE(p []byte) []byte {
	var b []byte
	b = binary.BigEndian.AppendUint16(b, uint16(len(p)))
	b = append(b, p...)
	b = append(b, 0, 1, 2) // g = 2
	ys := make([]byte, len(p))
	ys[0], ys[len(ys)-1] = 1, 7
	b = binary.BigEndian.AppendUint16(b, uint16(len(ys)))
	b = append(b, ys...)
	return append(b, 0x04, 0x01, 0, 4, 1, 2, 3, 4) // signature (not read)
}

func TestParseServerDHParamsNamedGroups(t *testing.T) {
	for file, want := range map[string]string{"ffdhe2048.hex": "ffdhe2048", "modp_2048.hex": "modp2048"} {
		p, g, ys, err := ParseServerDHParams(dhSKE(hexFile(t, file)))
		if err != nil {
			t.Fatal(err)
		}
		if p.BitLen() != 2048 || g.Int64() != 2 || ys.Sign() <= 0 {
			t.Fatalf("%s: bits %d g %v", file, p.BitLen(), g)
		}
		if got := DHGroupName(p); got != want {
			t.Fatalf("%s: named %q, want %q", file, got, want)
		}
	}
	ske := dhSKE(hexFile(t, "ffdhe2048.hex"))
	for _, cut := range []int{0, 1, 100, 258, 261, 270} {
		if _, _, _, err := ParseServerDHParams(ske[:cut]); err == nil {
			t.Fatalf("truncated at %d should fail", cut)
		}
	}
	if _, _, _, err := ParseServerDHParams(dhSKE(make([]byte, 128))); err == nil {
		t.Fatal("an even or zero prime should be rejected")
	}
}

func TestBuildClientHello(t *testing.T) {
	rec := buildClientHello(helloSpec{ServerName: "www.example.test", Suites: []uint16{0x009F, 0x0033}, Groups: ffdheGroups}, make([]byte, 32))
	if rec[0] != recordHandshake || int(binary.BigEndian.Uint16(rec[3:])) != len(rec)-5 {
		t.Fatal("bad record header")
	}
	hs := rec[5:]
	if hs[0] != 1 || int(hs[1])<<16|int(hs[2])<<8|int(hs[3]) != len(hs)-4 {
		t.Fatal("bad handshake header")
	}
	ch := parseFakeClientHello(hs[4:])
	if ch == nil || ch.version != versionTLS12 {
		t.Fatalf("hello did not parse: %+v", ch)
	}
	if len(ch.suites) != 3 || ch.suites[0] != 0x009F || ch.suites[2] != scsvRenegotiation {
		t.Fatalf("suites: %x", ch.suites)
	}
	if len(ch.groups) != 5 || ch.groups[0] != groupFFDHE2048 || ch.sni != "www.example.test" {
		t.Fatalf("groups %x sni %q", ch.groups, ch.sni)
	}
	ip := parseFakeClientHello(buildClientHello(helloSpec{ServerName: "192.0.2.1", Suites: []uint16{0x009F}}, make([]byte, 32))[9:])
	if ip.sni != "" || ip.groups != nil {
		t.Fatalf("an IP must not be sent as SNI, and no groups were asked for: %+v", ip)
	}
}

type fakeHello struct {
	version uint16
	suites  []uint16
	groups  []uint16
	sni     string
}

func parseFakeClientHello(b []byte) *fakeHello {
	defer func() { _ = recover() }()
	h := &fakeHello{version: binary.BigEndian.Uint16(b)}
	b = b[34:]
	b = b[1+int(b[0]):]
	n := int(binary.BigEndian.Uint16(b))
	for i := 0; i < n; i += 2 {
		h.suites = append(h.suites, binary.BigEndian.Uint16(b[2+i:]))
	}
	b = b[2+n:]
	b = b[1+int(b[0]):]
	if len(b) < 2 {
		return h
	}
	b = b[2:]
	for len(b) >= 4 {
		typ, l := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		d := b[4 : 4+l]
		b = b[4+l:]
		switch typ {
		case 0:
			h.sni = string(d[5:])
		case 10:
			for i := 2; i < len(d); i += 2 {
				h.groups = append(h.groups, binary.BigEndian.Uint16(d[i:]))
			}
		}
	}
	return h
}

// fakeTLS12 is a minimal TLS 1.2 server: it answers a ClientHello with a
// crafted ServerHello, Certificate, ServerKeyExchange and ServerHelloDone,
// or with a handshake_failure alert. It can do nothing else, which is all
// the probes need. (Go's TLS server cannot do DHE.)
type fakeTLS12 struct {
	suites   []uint16 // accepted, in server preference order
	dhPrime  []byte   // the server's configured group
	rfc7919  []byte   // sent when the client offers ffdhe groups; nil = ignore the extension
	curves   []uint16 // curves accepted for ECDHE
	cert     []byte
	fragment bool // split the flight into small records

	mu     sync.Mutex
	hellos int
	snis   []string
}

func (f *fakeTLS12) start(t *testing.T) (host, port string) {
	t.Helper()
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
			go f.serve(c)
		}
	}()
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	return h, p
}

func (f *fakeTLS12) serve(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	var hdr [5]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return
	}
	body := make([]byte, binary.BigEndian.Uint16(hdr[3:]))
	if _, err := io.ReadFull(c, body); err != nil || len(body) < 40 {
		return
	}
	ch := parseFakeClientHello(body[4:])
	f.mu.Lock()
	f.hellos++
	f.snis = append(f.snis, ch.sni)
	f.mu.Unlock()
	alert := []byte{recordAlert, 3, 3, 0, 2, 2, 40}
	var suite uint16
	for _, s := range f.suites {
		if indexOf(ch.suites, s) >= 0 {
			suite = s
			break
		}
	}
	if suite == 0 {
		c.Write(alert)
		return
	}
	var ske []byte
	switch suiteKex(suite) {
	case "DHE":
		p := f.dhPrime
		if indexOf(ch.groups, groupFFDHE2048) >= 0 && f.rfc7919 != nil {
			p = f.rfc7919
		}
		ske = dhSKE(p)
	case "ECDHE":
		var curve uint16
		for _, g := range f.curves {
			if indexOf(ch.groups, g) >= 0 {
				curve = g
				break
			}
		}
		if curve == 0 {
			c.Write(alert)
			return
		}
		ske = append([]byte{3, byte(curve >> 8), byte(curve), 4}, 4, 1, 2, 3)
	}
	msg := func(typ byte, b []byte) []byte {
		return append([]byte{typ, byte(len(b) >> 16), byte(len(b) >> 8), byte(len(b))}, b...)
	}
	sh := append([]byte{3, 3}, make([]byte, 32)...)
	sh = append(sh, 0, byte(suite>>8), byte(suite), 0)
	cl := len(f.cert)
	certs := append([]byte{byte((cl + 3) >> 16), byte((cl + 3) >> 8), byte(cl + 3), byte(cl >> 16), byte(cl >> 8), byte(cl)}, f.cert...)
	flight := append(msg(hsServerHello, sh), msg(hsCertificate, certs)...)
	if ske != nil {
		flight = append(flight, msg(hsServerKeyExchange, ske)...)
	}
	flight = append(flight, msg(hsServerHelloDone, nil)...)
	chunk := len(flight)
	if f.fragment {
		chunk = 97 // splits messages, and the 4-byte headers, across records
	}
	for len(flight) > 0 {
		n := min(chunk, len(flight))
		c.Write(append([]byte{recordHandshake, 3, 3, byte(n >> 8), byte(n)}, flight[:n]...))
		flight = flight[n:]
	}
	io.Copy(io.Discard, c)
}

func selfSigned(t *testing.T, key any, pub any, names ...string) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func p256Cert(t *testing.T, names ...string) []byte {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return selfSigned(t, k, &k.PublicKey, names...)
}

func scan(t *testing.T, host, port string) ([]asset.CryptoAsset, error) {
	t.Helper()
	s := New()
	s.Timeout = 3 * time.Second
	s.HTTP = nil
	var got []asset.CryptoAsset
	err := s.scanTLS(context.Background(), host, port, asset.ExposureInternal, func(a asset.CryptoAsset) { got = append(got, a) })
	return got, err
}

func TestDHEServerAccepted(t *testing.T) {
	f := &fakeTLS12{suites: []uint16{0x009E, 0x0033}, dhPrime: hexFile(t, "modp_2048.hex"),
		rfc7919: hexFile(t, "ffdhe2048.hex"), cert: p256Cert(t, "example.test", "www.example.test"), fragment: true}
	h, p := f.start(t)
	got, err := scan(t, h, p)
	if err != nil {
		t.Fatal(err)
	}
	dh := find(got, asset.UsageKeyExchange, "tls12-dhe")
	if dh == nil || dh.Algorithm != "DH-2048" || dh.Attributes["named_group"] != "modp2048" ||
		dh.Attributes["rfc7919_group"] != "ffdhe2048" || dh.Attributes["cipher_suite"] != "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256" {
		t.Fatalf("DHE asset: %+v", dh)
	}
	sum := find(got, asset.UsageProtocol, "endpoint-summary")
	if sum == nil || sum.Algorithm != "TLS-1.2" {
		t.Fatalf("summary: %+v", sum)
	}
	want := map[string]string{
		"tls13_supported": "false", "tls12_supported": "true", "tls11_or_lower_supported": "false",
		"tls12_cipher_suites":   "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
		"cnsa1_tls12_compliant": "false", "tls12_dhe": "DH-2048 modp2048", "system_type": "tls",
		"cert_key_algorithm": asset.ECDSAP256, "negotiated_group": "DH-2048",
	}
	for k, v := range want {
		if sum.Attributes[k] != v {
			t.Errorf("summary %s = %q, want %q", k, sum.Attributes[k], v)
		}
	}
	leaf := find(got, asset.UsageCertificate, "")
	if leaf == nil || leaf.Attributes["sans"] != "example.test,www.example.test" {
		t.Fatalf("leaf with sans expected: %+v", leaf)
	}
	// Polite: suites accepted + 1 for enumeration, 2 for DHE, plus the 10
	// handshakes Go's stack tries first.
	if f.hellos > 10+3+2 {
		t.Fatalf("too many handshakes: %d", f.hellos)
	}
}

func TestDHERefused(t *testing.T) {
	// ECDHE only: the DHE probe gets an alert and nothing is emitted for DH.
	f := &fakeTLS12{suites: []uint16{0xC02F}, curves: []uint16{groupP256}, cert: p256Cert(t, "example.test")}
	h, p := f.start(t)
	s := New()
	s.Timeout = 3 * time.Second
	d, err := s.probeDHE(context.Background(), endpoint{Host: h, Port: p})
	if d != nil || err == nil {
		t.Fatalf("want a refusal, got %+v %v", d, err)
	}
	var alert alertError
	if !errorsAs(err, &alert) || alert.Description != 40 {
		t.Fatalf("want handshake_failure alert, got %v", err)
	}
	got, _ := scan(t, h, p)
	for _, a := range got {
		if asset.Family(a.Algorithm) == "DH" {
			t.Fatalf("no DH asset expected: %+v", a)
		}
	}
	sum := find(got, asset.UsageProtocol, "endpoint-summary")
	if sum == nil || sum.Attributes["tls12_groups_accepted"] != asset.ECDHP256 || sum.Attributes["tls12_dhe"] != "" {
		t.Fatalf("summary: %+v", sum)
	}
}

func errorsAs(err error, target *alertError) bool {
	for err != nil {
		if a, ok := err.(alertError); ok {
			*target = a
			return true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

func TestDHEServerIgnoringRFC7919(t *testing.T) {
	f := &fakeTLS12{suites: []uint16{0x009F}, dhPrime: hexFile(t, "modp_2048.hex"), cert: p256Cert(t, "example.test")}
	h, p := f.start(t)
	s := New()
	s.Timeout = 3 * time.Second
	d, err := s.probeDHE(context.Background(), endpoint{Host: h, Port: p})
	if err != nil || d.Named != "modp2048" || d.RFC7919Group != "" {
		t.Fatalf("%+v %v", d, err)
	}
}

func TestCNSATLS12Compliant(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeTLS12{suites: []uint16{0xC030, 0x009F}, curves: []uint16{groupP384},
		dhPrime: make3072Prime(), cert: selfSigned(t, k, &k.PublicKey, "example.test")}
	h, p := f.start(t)
	got, err := scan(t, h, p)
	if err != nil {
		t.Fatal(err)
	}
	sum := find(got, asset.UsageProtocol, "endpoint-summary")
	if sum == nil || sum.Attributes["cnsa1_tls12_compliant"] != "true" || sum.Attributes["cnsa1_tls12_issues"] != "" {
		t.Fatalf("want CNSA 1.0 compliant, got %+v", sum)
	}
	if sum.Attributes["tls12_groups_accepted"] != asset.ECDHP384 || sum.Attributes["tls12_dhe"] != "DH-3072 custom" {
		t.Fatalf("summary: %+v", sum.Attributes)
	}
}

// make3072Prime returns an odd 3072-bit number. The parser does not test
// primality (a 3072-bit test per probe would be slow), so this is enough.
func make3072Prime() []byte {
	b := bytes.Repeat([]byte{0xAB}, 384)
	b[0], b[383] = 0xFF, 0x01
	return b
}

func TestCNSA1TLS12Rules(t *testing.T) {
	k384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	c384, _ := x509.ParseCertificate(selfSigned(t, k384, &k384.PublicKey, "example.test"))
	c256, _ := x509.ParseCertificate(p256Cert(t, "example.test"))
	base := func() *TLS12Result {
		return &TLS12Result{Supported: true, Complete: true, Suites: []uint16{0xC02C}, Groups: []uint16{groupP384}}
	}
	if ok, issues := CNSA1TLS12(base(), c384); !ok {
		t.Fatalf("P-384 ECDHE-ECDSA AES-256-GCM should pass: %v", issues)
	}
	cases := map[string]func(*TLS12Result) *x509.Certificate{
		"cipher suites outside": func(r *TLS12Result) *x509.Certificate { r.Suites = append(r.Suites, 0xC02B); return c384 },
		"curves other than":     func(r *TLS12Result) *x509.Certificate { r.Groups = append(r.Groups, groupX25519); return c384 },
		"2048-bit group": func(r *TLS12Result) *x509.Certificate {
			r.Suites = []uint16{0x009F}
			r.DHE = &DHEResult{Bits: 2048}
			return c384
		},
		"certificate key is ECDSA-P256": func(r *TLS12Result) *x509.Certificate { return c256 },
		"incomplete":                    func(r *TLS12Result) *x509.Certificate { r.Complete = false; return c384 },
	}
	for want, mutate := range cases {
		r := base()
		leaf := mutate(r)
		ok, issues := CNSA1TLS12(r, leaf)
		if ok || !strings.Contains(strings.Join(issues, ";"), want) {
			t.Errorf("%s: ok=%v issues=%v", want, ok, issues)
		}
	}
	if ok, _ := CNSA1TLS12(nil, c384); ok {
		t.Fatal("no TLS 1.2 is not compliant TLS 1.2")
	}
}

// Go's own TLS server: enumeration must list exactly the TLS 1.2 suites it
// has enabled for an ECDSA certificate, and the summary must say TLS 1.3.
func TestEnumerateAgainstGoServer(t *testing.T) {
	h, p := tlsServer(t, nil, 0)
	got := scanOne(t, h, p)
	sum := find(got, asset.UsageProtocol, "endpoint-summary")
	if sum == nil {
		t.Fatal("no summary")
	}
	a := sum.Attributes
	if a["tls13_supported"] != "true" || a["tls12_supported"] != "true" || a["tls11_or_lower_supported"] != "false" {
		t.Fatalf("versions: %v", a)
	}
	suites := strings.Split(a["tls12_cipher_suites"], ",")
	if len(suites) < 3 || !strings.Contains(a["tls12_cipher_suites"], "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384") {
		t.Fatalf("suites: %v", suites)
	}
	for _, s := range suites {
		if !strings.HasPrefix(s, "TLS_ECDHE_RSA_") {
			t.Fatalf("httptest serves an RSA certificate with Go's default suites; unexpected %s", s)
		}
	}
	if a["cnsa1_tls12_compliant"] != "false" || !strings.Contains(a["tls12_groups_accepted"], "X25519") {
		t.Fatalf("cnsa/groups: %v", a)
	}
	if a["negotiated_group"] != asset.X25519MLKEM768 || a["pq_groups_supported"] == "" || a["cert_key_algorithm"] == "" || a["groups_accepted"] == "" {
		t.Fatalf("summary attributes: %v", a)
	}
	neg := find(got, asset.UsageKeyExchange, "negotiated")
	if neg.Attributes["tls12_cipher_suites"] != a["tls12_cipher_suites"] || neg.Attributes["tls13_supported"] != "true" {
		t.Fatal("the negotiated key-exchange asset should carry the endpoint facts too")
	}
}

func TestTLS13OnlyHasNoTLS12Facts(t *testing.T) {
	srvTLS13 := func() (string, string) {
		ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return &goCert, nil
		}})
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
				go func() { _ = c.(*tls.Conn).Handshake(); c.Close() }()
			}
		}()
		h, p, _ := net.SplitHostPort(ln.Addr().String())
		return h, p
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	goCert = tls.Certificate{Certificate: [][]byte{selfSigned(t, k, &k.PublicKey, "example.test")}, PrivateKey: k}
	h, p := srvTLS13()
	got, err := scan(t, h, p)
	if err != nil {
		t.Fatal(err)
	}
	sum := find(got, asset.UsageProtocol, "endpoint-summary")
	if sum == nil || sum.Algorithm != "TLS-1.3" || sum.Attributes["tls12_supported"] != "false" ||
		sum.Attributes["cnsa1_tls12_compliant"] != "n/a" || sum.Attributes["tls12_cipher_suites"] != "" {
		t.Fatalf("summary: %+v", sum)
	}
}

var goCert tls.Certificate
