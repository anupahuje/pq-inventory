package external

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

// This file speaks just enough TLS 1.2 by hand to learn what a server
// accepts that Go's crypto/tls cannot negotiate (finite-field DHE, CCM,
// Camellia, ARIA) and to list every TLS 1.2 cipher suite a server accepts.
//
// Each probe sends one ClientHello (RFC 5246 section 7.4.1.2), reads the
// server's first flight up to ServerKeyExchange or ServerHelloDone, and
// closes. It never sends ClientKeyExchange, so no session is established
// and no key is ever agreed.

// TLS record and handshake constants (RFC 5246 sections 6.2.1 and 7.4).
const (
	recordAlert     = 21
	recordHandshake = 22

	hsServerHello       = 2
	hsCertificate       = 11
	hsServerKeyExchange = 12
	hsServerHelloDone   = 14

	versionTLS12 = 0x0303

	scsvRenegotiation = 0x00ff // TLS_EMPTY_RENEGOTIATION_INFO_SCSV, RFC 5746

	maxFlightBytes = 256 << 10
	maxRecords     = 64
)

// Supported-group code points (IANA TLS Supported Groups; RFC 8422, RFC 7919).
const (
	groupP256      = 23
	groupP384      = 24
	groupP521      = 25
	groupX25519    = 29
	groupX448      = 30
	groupFFDHE2048 = 0x0100
	groupFFDHE3072 = 0x0101
	groupFFDHE4096 = 0x0102
	groupFFDHE6144 = 0x0103
	groupFFDHE8192 = 0x0104
)

var (
	tls12Curves = []uint16{groupP384, groupP256, groupP521, groupX25519, groupX448}
	ffdheGroups = []uint16{groupFFDHE2048, groupFFDHE3072, groupFFDHE4096, groupFFDHE6144, groupFFDHE8192}
)

func tls12GroupName(id uint16) string {
	switch id {
	case groupP256:
		return asset.ECDHP256
	case groupP384:
		return asset.ECDHP384
	case groupP521:
		return asset.ECDHP521
	case groupX25519:
		return asset.X25519
	case groupX448:
		return asset.X448
	case groupFFDHE2048:
		return "ffdhe2048"
	case groupFFDHE3072:
		return "ffdhe3072"
	case groupFFDHE4096:
		return "ffdhe4096"
	case groupFFDHE6144:
		return "ffdhe6144"
	case groupFFDHE8192:
		return "ffdhe8192"
	}
	return fmt.Sprintf("group-0x%04x", id)
}

// tls12Suite is one TLS 1.2 (or earlier) cipher suite the probe offers.
type tls12Suite struct {
	ID   uint16
	Name string // IANA name
	Kex  string // "ECDHE", "DHE", "RSA"
}

// tls12Candidates are the suites offered during enumeration, by IANA code
// point (TLS Cipher Suites registry; RFC 5246, 5288, 5289, 4492/8422, 7905,
// 6655, 7251, 5932, 6209). PSK, SRP, anonymous and export suites are left
// out: they are not public-key certificate suites or are long gone.
var tls12Candidates = []tls12Suite{
	{0xC02C, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "ECDHE"},
	{0xC030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "ECDHE"},
	{0x009F, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "DHE"},
	{0x009D, "TLS_RSA_WITH_AES_256_GCM_SHA384", "RSA"},
	{0xC02B, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "ECDHE"},
	{0xC02F, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "ECDHE"},
	{0xCCA9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE"},
	{0xCCA8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE"},
	{0xCCAA, "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "DHE"},
	{0x009E, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "DHE"},
	{0x00A3, "TLS_DHE_DSS_WITH_AES_256_GCM_SHA384", "DHE"},
	{0x00A2, "TLS_DHE_DSS_WITH_AES_128_GCM_SHA256", "DHE"},
	{0x009C, "TLS_RSA_WITH_AES_128_GCM_SHA256", "RSA"},
	{0xC0AD, "TLS_ECDHE_ECDSA_WITH_AES_256_CCM", "ECDHE"},
	{0xC0AC, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM", "ECDHE"},
	{0xC0AF, "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8", "ECDHE"},
	{0xC0AE, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8", "ECDHE"},
	{0xC09F, "TLS_DHE_RSA_WITH_AES_256_CCM", "DHE"},
	{0xC09E, "TLS_DHE_RSA_WITH_AES_128_CCM", "DHE"},
	{0xC0A3, "TLS_DHE_RSA_WITH_AES_256_CCM_8", "DHE"},
	{0xC0A2, "TLS_DHE_RSA_WITH_AES_128_CCM_8", "DHE"},
	{0xC09D, "TLS_RSA_WITH_AES_256_CCM", "RSA"},
	{0xC09C, "TLS_RSA_WITH_AES_128_CCM", "RSA"},
	{0xC0A1, "TLS_RSA_WITH_AES_256_CCM_8", "RSA"},
	{0xC0A0, "TLS_RSA_WITH_AES_128_CCM_8", "RSA"},
	{0xC05D, "TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384", "ECDHE"},
	{0xC05C, "TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256", "ECDHE"},
	{0xC061, "TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384", "ECDHE"},
	{0xC060, "TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256", "ECDHE"},
	{0xC053, "TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384", "DHE"},
	{0xC052, "TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256", "DHE"},
	{0xC051, "TLS_RSA_WITH_ARIA_256_GCM_SHA384", "RSA"},
	{0xC050, "TLS_RSA_WITH_ARIA_128_GCM_SHA256", "RSA"},
	{0xC024, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", "ECDHE"},
	{0xC028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", "ECDHE"},
	{0xC023, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", "ECDHE"},
	{0xC027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", "ECDHE"},
	{0x006B, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256", "DHE"},
	{0x0067, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", "DHE"},
	{0x006A, "TLS_DHE_DSS_WITH_AES_256_CBC_SHA256", "DHE"},
	{0x0040, "TLS_DHE_DSS_WITH_AES_128_CBC_SHA256", "DHE"},
	{0x003D, "TLS_RSA_WITH_AES_256_CBC_SHA256", "RSA"},
	{0x003C, "TLS_RSA_WITH_AES_128_CBC_SHA256", "RSA"},
	{0xC00A, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", "ECDHE"},
	{0xC014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "ECDHE"},
	{0xC009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", "ECDHE"},
	{0xC013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "ECDHE"},
	{0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA", "DHE"},
	{0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", "DHE"},
	{0x0038, "TLS_DHE_DSS_WITH_AES_256_CBC_SHA", "DHE"},
	{0x0032, "TLS_DHE_DSS_WITH_AES_128_CBC_SHA", "DHE"},
	{0x0088, "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA", "DHE"},
	{0x0045, "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA", "DHE"},
	{0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA", "RSA"},
	{0x002F, "TLS_RSA_WITH_AES_128_CBC_SHA", "RSA"},
	{0x0084, "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA", "RSA"},
	{0x0041, "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA", "RSA"},
	{0xC008, "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA", "ECDHE"},
	{0xC012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", "ECDHE"},
	{0x0016, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA", "DHE"},
	{0x0013, "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA", "DHE"},
	{0x000A, "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "RSA"},
	{0xC007, "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA", "ECDHE"},
	{0xC011, "TLS_ECDHE_RSA_WITH_RC4_128_SHA", "ECDHE"},
	{0x0005, "TLS_RSA_WITH_RC4_128_SHA", "RSA"},
	{0x0004, "TLS_RSA_WITH_RC4_128_MD5", "RSA"},
}

// maxSuiteProbes caps the handshakes one enumeration makes. Enumeration
// removes the suite the server picked and asks again, so it costs one
// handshake per accepted suite plus one, never more than this.
var maxSuiteProbes = len(tls12Candidates) + 1

var tls12SuiteByID = func() map[uint16]tls12Suite {
	m := make(map[uint16]tls12Suite, len(tls12Candidates))
	for _, c := range tls12Candidates {
		m[c.ID] = c
	}
	return m
}()

// SuiteName returns the IANA name of a cipher suite.
func SuiteName(id uint16) string {
	if c, ok := tls12SuiteByID[id]; ok {
		return c.Name
	}
	return tls.CipherSuiteName(id)
}

func suiteKex(id uint16) string { return tls12SuiteByID[id].Kex }

func suitesWithKex(ids []uint16, kex string) []uint16 {
	var out []uint16
	for _, id := range ids {
		if suiteKex(id) == kex {
			out = append(out, id)
		}
	}
	return out
}

func candidateIDs(kex string) []uint16 {
	var out []uint16
	for _, c := range tls12Candidates {
		if kex == "" || c.Kex == kex {
			out = append(out, c.ID)
		}
	}
	return out
}

// helloSpec is what one hand-built ClientHello offers.
type helloSpec struct {
	ServerName string   // SNI; empty or an IP literal sends no server_name
	Suites     []uint16 // cipher suites, in preference order
	Groups     []uint16 // supported_groups; empty omits the extension
}

// buildClientHello returns one TLS record holding a TLS 1.2 ClientHello
// (RFC 5246 section 7.4.1.2). random must be 32 bytes.
func buildClientHello(spec helloSpec, random []byte) []byte {
	var ext []byte
	addExt := func(typ uint16, data []byte) {
		ext = binary.BigEndian.AppendUint16(ext, typ)
		ext = binary.BigEndian.AppendUint16(ext, uint16(len(data)))
		ext = append(ext, data...)
	}
	// server_name, RFC 6066 section 3. IP literals are not allowed there.
	if n := spec.ServerName; n != "" && net.ParseIP(n) == nil && len(n) < 256 {
		var d []byte
		d = binary.BigEndian.AppendUint16(d, uint16(len(n)+3))
		d = append(d, 0) // name_type host_name
		d = binary.BigEndian.AppendUint16(d, uint16(len(n)))
		d = append(d, n...)
		addExt(0, d)
	}
	if len(spec.Groups) > 0 {
		// supported_groups, RFC 8422 section 5.1.1 and RFC 7919 section 3.
		var d []byte
		d = binary.BigEndian.AppendUint16(d, uint16(2*len(spec.Groups)))
		hasCurve := false
		for _, g := range spec.Groups {
			d = binary.BigEndian.AppendUint16(d, g)
			hasCurve = hasCurve || g < groupFFDHE2048
		}
		addExt(10, d)
		if hasCurve {
			addExt(11, []byte{1, 0}) // ec_point_formats: uncompressed
		}
	}
	// signature_algorithms, RFC 5246 section 7.4.1.4.1 (hash, signature
	// pairs) plus the RSA-PSS code points of RFC 8446 section 4.2.3. A wide
	// list, so that the server's certificate type never blocks a suite.
	sigAlgs := []uint16{
		0x0403, 0x0503, 0x0603, // ecdsa sha256/384/512
		0x0804, 0x0805, 0x0806, // rsa_pss_rsae
		0x0401, 0x0501, 0x0601, // rsa pkcs1
		0x0402, 0x0502, 0x0602, // dsa
		0x0203, 0x0201, 0x0202, // sha1 with ecdsa, rsa, dsa
	}
	sd := binary.BigEndian.AppendUint16(nil, uint16(2*len(sigAlgs)))
	for _, a := range sigAlgs {
		sd = binary.BigEndian.AppendUint16(sd, a)
	}
	addExt(13, sd)
	addExt(23, nil) // extended_master_secret, RFC 7627: some servers require it

	body := binary.BigEndian.AppendUint16(nil, versionTLS12)
	body = append(body, random[:32]...)
	body = append(body, 0) // empty session id: no resumption
	body = binary.BigEndian.AppendUint16(body, uint16(2*(len(spec.Suites)+1)))
	for _, s := range spec.Suites {
		body = binary.BigEndian.AppendUint16(body, s)
	}
	body = binary.BigEndian.AppendUint16(body, scsvRenegotiation)
	body = append(body, 1, 0) // compression: null only
	body = binary.BigEndian.AppendUint16(body, uint16(len(ext)))
	body = append(body, ext...)

	hs := []byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	hs = append(hs, body...)
	// Record version 3.1 for the first record, as RFC 5246 appendix E.1
	// suggests for compatibility.
	rec := []byte{recordHandshake, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}
	return append(rec, hs...)
}

// serverFlight is what a server sent in reply to a ClientHello.
type serverFlight struct {
	Version     uint16   // ServerHello.server_version
	Suite       uint16   // ServerHello.cipher_suite
	Certs       [][]byte // DER certificates, leaf first, if a Certificate message was read
	KeyExchange []byte   // ServerKeyExchange body, nil when the suite has none
}

// alertError is a TLS alert (RFC 5246 section 7.2): how a server refuses.
type alertError struct{ Level, Description byte }

func (a alertError) Error() string {
	name := map[byte]string{40: "handshake_failure", 47: "illegal_parameter", 70: "protocol_version",
		71: "insufficient_security", 80: "internal_error", 86: "inappropriate_fallback", 112: "unrecognized_name"}[a.Description]
	if name == "" {
		name = fmt.Sprint(a.Description)
	}
	return "server sent TLS alert " + name
}

// readServerFlight reads records until it has the ServerHello (helloOnly),
// or the ServerKeyExchange, or ServerHelloDone. Handshake messages may be
// split across records or share one (RFC 5246 section 6.2.1).
func readServerFlight(r io.Reader, helloOnly bool) (*serverFlight, error) {
	var buf []byte
	f := &serverFlight{}
	gotHello := false
	for rec := 0; rec < maxRecords; rec++ {
		var hdr [5]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil, fmt.Errorf("reading TLS record: %w", err)
		}
		n := int(binary.BigEndian.Uint16(hdr[3:]))
		if hdr[1] != 3 || n == 0 || n > 16384+2048 {
			return nil, errors.New("not a TLS record")
		}
		frag := make([]byte, n)
		if _, err := io.ReadFull(r, frag); err != nil {
			return nil, fmt.Errorf("reading TLS record: %w", err)
		}
		switch hdr[0] {
		case recordAlert:
			if n >= 2 {
				return nil, alertError{frag[0], frag[1]}
			}
			return nil, errors.New("malformed TLS alert")
		case recordHandshake:
		default:
			return nil, fmt.Errorf("unexpected TLS record type %d", hdr[0])
		}
		buf = append(buf, frag...)
		if len(buf) > maxFlightBytes {
			return nil, errors.New("server flight too large")
		}
		for len(buf) >= 4 {
			l := int(buf[1])<<16 | int(buf[2])<<8 | int(buf[3])
			if l > maxFlightBytes {
				return nil, errors.New("handshake message too large")
			}
			if len(buf) < 4+l {
				break
			}
			typ, msg := buf[0], buf[4:4+l]
			buf = buf[4+l:]
			switch typ {
			case hsServerHello:
				if err := parseServerHello(msg, f); err != nil {
					return nil, err
				}
				gotHello = true
				if helloOnly {
					return f, nil
				}
			case hsCertificate:
				f.Certs = parseCertificateMsg(msg)
			case hsServerKeyExchange:
				if !gotHello {
					return nil, errors.New("ServerKeyExchange before ServerHello")
				}
				f.KeyExchange = append([]byte{}, msg...)
				return f, nil
			case hsServerHelloDone:
				if !gotHello {
					return nil, errors.New("ServerHelloDone before ServerHello")
				}
				return f, nil
			}
		}
	}
	return nil, errors.New("server flight did not finish")
}

// parseServerHello reads server_version and cipher_suite (RFC 5246 section
// 7.4.1.3). A supported_versions extension (RFC 8446 section 4.2.1) wins
// over the legacy version field.
func parseServerHello(m []byte, f *serverFlight) error {
	if len(m) < 35 {
		return errors.New("truncated ServerHello")
	}
	f.Version = binary.BigEndian.Uint16(m)
	sid := int(m[34])
	p := m[35:]
	if len(p) < sid+3 {
		return errors.New("truncated ServerHello")
	}
	p = p[sid:]
	f.Suite = binary.BigEndian.Uint16(p)
	p = p[3:] // suite + compression method
	if len(p) < 2 {
		return nil // no extensions
	}
	el := int(binary.BigEndian.Uint16(p))
	p = p[2:]
	if el > len(p) {
		return errors.New("truncated ServerHello extensions")
	}
	p = p[:el]
	for len(p) >= 4 {
		typ, l := binary.BigEndian.Uint16(p), int(binary.BigEndian.Uint16(p[2:]))
		p = p[4:]
		if l > len(p) {
			return errors.New("truncated ServerHello extension")
		}
		if typ == 43 && l == 2 {
			f.Version = binary.BigEndian.Uint16(p)
		}
		p = p[l:]
	}
	return nil
}

// parseCertificateMsg splits a Certificate message (RFC 5246 section 7.4.2)
// into DER certificates. Malformed input yields what was readable.
func parseCertificateMsg(m []byte) [][]byte {
	if len(m) < 3 {
		return nil
	}
	total := int(m[0])<<16 | int(m[1])<<8 | int(m[2])
	p := m[3:]
	if total < len(p) {
		p = p[:total]
	}
	var out [][]byte
	for len(p) >= 3 {
		l := int(p[0])<<16 | int(p[1])<<8 | int(p[2])
		p = p[3:]
		if l > len(p) {
			break
		}
		out = append(out, append([]byte{}, p[:l]...))
		p = p[l:]
	}
	return out
}

// ecdheCurve returns the named curve of an ECDHE ServerKeyExchange
// (RFC 8422 section 5.4: curve_type named_curve(3), then the NamedCurve).
func ecdheCurve(ske []byte) (uint16, bool) {
	if len(ske) < 4 || ske[0] != 3 {
		return 0, false
	}
	return binary.BigEndian.Uint16(ske[1:]), true
}

// endpoint is where a probe connects and what name it asks for.
type endpoint struct {
	Host string // hostname or IP to dial
	Port string
	SNI  string // server name when Host is an IP
}

func (e endpoint) addr() string { return net.JoinHostPort(e.Host, e.Port) }

func (e endpoint) serverName() string {
	if e.SNI != "" {
		return e.SNI
	}
	return e.Host
}

func (s *Scanner) dial(ctx context.Context, addr string) (net.Conn, error) {
	if s.Dial != nil {
		return s.Dial(ctx, "tcp", addr)
	}
	d := net.Dialer{Timeout: s.Timeout}
	return d.DialContext(ctx, "tcp", addr)
}

// tls12Hello sends one hand-built ClientHello and returns the server's
// reply. It then sends a close_notify alert and closes.
func (s *Scanner) tls12Hello(ctx context.Context, ep endpoint, spec helloSpec, helloOnly bool) (*serverFlight, error) {
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	conn, err := s.dial(ctx, ep.addr())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(s.Timeout))
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return nil, err
	}
	spec.ServerName = ep.serverName()
	if _, err := conn.Write(buildClientHello(spec, random)); err != nil {
		return nil, err
	}
	f, err := readServerFlight(conn, helloOnly)
	if err == nil {
		// close_notify (RFC 5246 section 7.2.1), so the server sees a clean end.
		_, _ = conn.Write([]byte{recordAlert, 0x03, 0x03, 0, 2, 1, 0})
	}
	return f, err
}

// TLS12Result is what the hand-built TLS 1.2 probes observed.
type TLS12Result struct {
	Supported bool     // the server completed a ServerHello at TLS 1.2
	Suites    []uint16 // every offered suite the server accepted, in the server's order of choice
	Complete  bool     // enumeration ended with a refusal, not the cap or an error
	Groups    []uint16 // curves accepted for ECDHE at TLS 1.2
	// Chain is the certificate chain sent at TLS 1.2, leaf first. It can
	// differ from the one a TLS 1.3 client gets.
	Chain []*x509.Certificate
	DHE   *DHEResult
}

// SuiteNames returns the accepted suites as IANA names.
func (r *TLS12Result) SuiteNames() []string {
	out := make([]string, len(r.Suites))
	for i, id := range r.Suites {
		out[i] = SuiteName(id)
	}
	return out
}

// probeTLS12 lists the TLS 1.2 cipher suites the server accepts, the curves
// it accepts for ECDHE, and its DHE group. Handshakes run one at a time.
func (s *Scanner) probeTLS12(ctx context.Context, ep endpoint) *TLS12Result {
	r := &TLS12Result{}
	remaining := candidateIDs("")
	for i := 0; i < maxSuiteProbes && len(remaining) > 0 && ctx.Err() == nil; i++ {
		// The first handshake also reads the certificate, which can differ
		// from the one a TLS 1.3 client gets.
		f, err := s.tls12Hello(ctx, ep, helloSpec{Suites: remaining, Groups: tls12Curves}, i > 0)
		if err != nil {
			var alert alertError
			r.Complete = errors.As(err, &alert)
			break
		}
		at := indexOf(remaining, f.Suite)
		if f.Version != versionTLS12 || at < 0 {
			// An older version, or a suite we did not offer: stop.
			r.Complete = f.Version != versionTLS12
			break
		}
		r.Supported = true
		r.Suites = append(r.Suites, f.Suite)
		remaining = append(remaining[:at:at], remaining[at+1:]...)
		if i == 0 {
			for _, der := range f.Certs {
				c, err := x509.ParseCertificate(der)
				if err != nil {
					break
				}
				r.Chain = append(r.Chain, c)
			}
		}
	}
	if len(remaining) == 0 {
		r.Complete = true
	}
	if !r.Supported {
		return r
	}
	if ecdhe := suitesWithKex(r.Suites, "ECDHE"); len(ecdhe) > 0 {
		for _, g := range tls12Curves {
			f, err := s.tls12Hello(ctx, ep, helloSpec{Suites: ecdhe, Groups: []uint16{g}}, false)
			if err != nil || f.Version != versionTLS12 {
				continue
			}
			if c, ok := ecdheCurve(f.KeyExchange); ok && c == g {
				r.Groups = append(r.Groups, g)
			}
		}
	}
	if s.DHE && (len(suitesWithKex(r.Suites, "DHE")) > 0 || !r.Complete) {
		r.DHE, _ = s.probeDHE(ctx, ep)
	}
	return r
}

func indexOf(list []uint16, v uint16) int {
	for i, x := range list {
		if x == v {
			return i
		}
	}
	return -1
}

// cnsaTLS12Suites are the TLS 1.2 cipher suites of the CNSA 1.0 profile,
// RFC 9151 section 6.
var cnsaTLS12Suites = map[uint16]bool{0xC02C: true, 0xC030: true, 0x009D: true, 0x009F: true}

// CNSA1TLS12 says whether an endpoint's TLS 1.2 configuration keeps to CNSA
// 1.0 as profiled for TLS in RFC 9151: only the four AES-256-GCM/SHA-384
// suites of section 6, secp384r1 for ECDHE (section 5.1), DHE with a 3072-bit
// or larger modulus (section 5.3), and an RSA key of 3072 bits or more
// (section 5.2) or an ECDSA P-384 key in the certificate. NSA PP-26-4956 p.2
// asks for TLS 1.2 "per CNSA 1.0" where TLS 1.3 is not possible.
//
// RFC 9151 is stricter in two ways this check does not apply: it allows only
// 3072 and 4096-bit moduli (larger ones pass here), and it forbids versions
// below TLS 1.2, which is reported separately as tls11_or_lower_supported.
func CNSA1TLS12(t *TLS12Result, leaf *x509.Certificate) (ok bool, issues []string) {
	if t == nil || !t.Supported {
		return false, []string{"TLS 1.2 is not supported"}
	}
	var bad []string
	for _, id := range t.Suites {
		if !cnsaTLS12Suites[id] {
			bad = append(bad, SuiteName(id))
		}
	}
	if len(bad) > 0 {
		more := ""
		if len(bad) > 4 {
			more = fmt.Sprintf(" and %d more", len(bad)-4)
			bad = bad[:4]
		}
		issues = append(issues, "accepts cipher suites outside CNSA 1.0: "+joinComma(bad)+more)
	}
	if !t.Complete {
		issues = append(issues, "cipher suite list is incomplete")
	}
	if len(suitesWithKex(t.Suites, "ECDHE")) > 0 {
		var other []string
		for _, g := range t.Groups {
			if g != groupP384 {
				other = append(other, tls12GroupName(g))
			}
		}
		if len(other) > 0 {
			issues = append(issues, "ECDHE accepts curves other than P-384: "+joinComma(other))
		} else if len(t.Groups) == 0 {
			issues = append(issues, "ECDHE curve could not be measured")
		}
	}
	if len(suitesWithKex(t.Suites, "DHE")) > 0 {
		switch {
		case t.DHE == nil:
			issues = append(issues, "DHE group size could not be measured")
		case t.DHE.Bits < 3072:
			issues = append(issues, fmt.Sprintf("DHE uses a %d-bit group (3072 or more needed)", t.DHE.Bits))
		}
	}
	if len(t.Chain) > 0 {
		leaf = t.Chain[0]
	}
	if leaf == nil {
		issues = append(issues, "certificate key could not be read")
	} else {
		alg, bits := asset.FromPublicKey(leaf.PublicKey)
		if !(alg == asset.ECDSAP384 || asset.Family(alg) == "RSA" && bits >= 3072) {
			issues = append(issues, "certificate key is "+alg+" (RSA-3072+ or ECDSA P-384 needed)")
		}
	}
	return len(issues) == 0, issues
}

func joinComma(s []string) string {
	out := ""
	for i, x := range s {
		if i > 0 {
			out += ", "
		}
		out += x
	}
	return out
}
