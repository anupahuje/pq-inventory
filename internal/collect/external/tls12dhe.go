package external

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

// TLS 1.2 finite-field Diffie-Hellman (DHE) probe.
//
// Go's crypto/tls has no DHE cipher suites, so a Go handshake cannot tell
// whether a server still accepts them or how large its group is. The probe
// sends a hand-built ClientHello that offers only DHE_RSA and DHE_DSS
// suites, reads ServerHello, Certificate and ServerKeyExchange, takes the
// prime from ServerDHParams (RFC 5246 section 7.4.3) and closes.
//
// It runs twice: once without supported_groups, which makes the server use
// the group it is configured with, and once offering only the RFC 7919
// ffdhe groups, which shows whether the server negotiates named groups
// (RFC 7919 section 4).

// DHEResult is what a server's DHE ServerKeyExchange showed.
type DHEResult struct {
	Suite uint16
	Bits  int    // bit length of the prime
	Named string // "ffdhe2048", "modp2048", ... or "custom"
	// RFC7919Group is the named group the server chose when the client
	// offered only ffdhe groups; empty when it refused or ignored them.
	RFC7919Group string
}

// ParseServerDHParams reads dh_p, dh_g and dh_Ys from a DHE
// ServerKeyExchange body (RFC 5246 section 7.4.3: three opaque<1..2^16-1>
// vectors, followed by the signature, which is not read).
func ParseServerDHParams(ske []byte) (p, g, ys *big.Int, err error) {
	next := func() (*big.Int, error) {
		if len(ske) < 2 {
			return nil, errors.New("truncated ServerDHParams")
		}
		n := int(binary.BigEndian.Uint16(ske))
		if n == 0 || len(ske) < 2+n {
			return nil, errors.New("truncated ServerDHParams")
		}
		v := new(big.Int).SetBytes(ske[2 : 2+n])
		ske = ske[2+n:]
		return v, nil
	}
	if p, err = next(); err != nil {
		return nil, nil, nil, err
	}
	if g, err = next(); err != nil {
		return nil, nil, nil, err
	}
	if ys, err = next(); err != nil {
		return nil, nil, nil, err
	}
	if p.BitLen() < 256 || p.Bit(0) == 0 {
		return nil, nil, nil, errors.New("ServerDHParams prime is not plausible")
	}
	return p, g, ys, nil
}

// knownDHPrimes maps SHA-256 of a prime's big-endian bytes to the name of
// the standard group it belongs to. The hashes were computed from the
// primes built into OpenSSL 3.6 (ffdhe* and modp_* groups, dh_* for RFC
// 5114) and, for the 1024-bit Oakley group, from golang.org/x/crypto/ssh;
// the modp2048 hash was checked against both sources.
var knownDHPrimes = map[string]string{
	// RFC 7919 appendix A.
	"9cd3b7f336872f46c09428d1bbc19877a4d440512cda8d1c1cf0cd6e33698966": "ffdhe2048",
	"0eaf67db3a839156d5013494a5318a772b5697d270d721f37f092efc69ea5a17": "ffdhe3072",
	"4648414224ac881b3d0dc59b466f96d06a558278776807797ecf1f66ff397b3e": "ffdhe4096",
	"227ac9066b3ddd9e193670cda2388fa884f65ba0cf98b742d1fe77a6687c79c7": "ffdhe6144",
	"770b14efaf6f049929c523113b3fa99a8d11dab1b18af3609590122075d19833": "ffdhe8192",
	// RFC 2409 section 6.2 (Oakley group 2), the group of the Logjam attack.
	"3f35a3f5f6c4376a744acad409bb22f8d897f949d2311d885adaa890981b67a0": "modp1024",
	// RFC 3526 MODP groups 5 and 14 to 18.
	"64fcc83ec403930bf18393dbc883ccaa1fbb08ac876f77f7aa99748ca945019b": "modp1536",
	"d66436f79bbd6b2e38c0ffbd079be904d2641415e2e67140e09448be9a60890e": "modp2048",
	"48cf8b092fbce4359d9871abf74f98e25b6163379eaa15cd9087e800c6d1c55c": "modp3072",
	"4ee95187682bcb230ad26a95205f6920e84708f6251b3894329b09ec23919e33": "modp4096",
	"d1bfe6d0925ce7e4da262b62861514a7755e35831e429f343e7b864848657efd": "modp6144",
	"39ab4feab950a3128fb71accb9fc3965d857012e081998a85996e3ea8b3c3bcf": "modp8192",
	// RFC 5114 sections 2.1 to 2.3.
	"44c55cfee5c075927cf682da5b681bdecbd5c3eb0784c14f5dce7610f0ef133d": "rfc5114-1024-160",
	"bfe545862ca102ad1eeddb5fbfa5bf855ac4995c56a8b408ce3fe099dce93a9d": "rfc5114-2048-224",
	"0b7835722cb619827610c2549fdda5587421686c4409a13865e76225522ddcc9": "rfc5114-2048-256",
}

// DHGroupName names a prime: an RFC 7919, RFC 3526, RFC 2409 or RFC 5114
// group, or "custom" for anything else (server-generated parameters).
func DHGroupName(p *big.Int) string {
	h := sha256.Sum256(p.Bytes())
	if n, ok := knownDHPrimes[hex.EncodeToString(h[:])]; ok {
		return n
	}
	return "custom"
}

// dheFromFlight turns a server flight into a DHEResult. It returns an error
// when the server did not choose a DHE suite at TLS 1.2 or earlier.
func dheFromFlight(f *serverFlight) (*DHEResult, error) {
	if suiteKex(f.Suite) != "DHE" {
		return nil, fmt.Errorf("server chose non-DHE suite 0x%04x", f.Suite)
	}
	if f.KeyExchange == nil {
		return nil, errors.New("no ServerKeyExchange")
	}
	p, _, _, err := ParseServerDHParams(f.KeyExchange)
	if err != nil {
		return nil, err
	}
	return &DHEResult{Suite: f.Suite, Bits: p.BitLen(), Named: DHGroupName(p)}, nil
}

// probeDHE makes the two DHE handshakes. It returns nil and the refusal
// when the server accepts no DHE suite.
func (s *Scanner) probeDHE(ctx context.Context, ep endpoint) (*DHEResult, error) {
	dhe := candidateIDs("DHE")
	var res *DHEResult
	f, err := s.tls12Hello(ctx, ep, helloSpec{Suites: dhe}, false)
	if err == nil {
		res, err = dheFromFlight(f)
	}
	// RFC 7919 variant. A server that follows RFC 7919 picks one of the
	// offered groups or refuses DHE; an older server ignores the extension
	// and sends its own group, which then is not an ffdhe prime.
	f2, err2 := s.tls12Hello(ctx, ep, helloSpec{Suites: dhe, Groups: ffdheGroups}, false)
	if err2 == nil {
		if r2, e := dheFromFlight(f2); e == nil {
			if res == nil {
				res, err = r2, nil
			}
			if len(r2.Named) > 5 && r2.Named[:5] == "ffdhe" {
				res.RFC7919Group = r2.Named
			}
		}
	}
	if res == nil {
		return nil, err
	}
	return res, nil
}

// DHEAsset is the key-exchange asset for an accepted DHE suite.
func DHEAsset(loc string, d *DHEResult, exp asset.Exposure) asset.CryptoAsset {
	attrs := map[string]string{
		"role":         "tls12-dhe",
		"cipher_suite": SuiteName(d.Suite),
		"named_group":  d.Named,
		"tls_version":  "TLS 1.2",
	}
	obs := fmt.Sprintf("The server accepts finite-field Diffie-Hellman at TLS 1.2 (%s) with a %d-bit group", SuiteName(d.Suite), d.Bits)
	if d.Named == "custom" {
		obs += " that is not a standard named group."
	} else {
		obs += " (" + d.Named + ")."
	}
	if d.RFC7919Group != "" {
		attrs["rfc7919_group"] = d.RFC7919Group
		obs += " Offered only RFC 7919 groups, it chose " + d.RFC7919Group + "."
	}
	a := asset.CryptoAsset{
		Source: asset.SourceExternal, Location: loc, Usage: asset.UsageKeyExchange,
		Algorithm: fmt.Sprintf("DH-%d", d.Bits), KeyBits: d.Bits, Exposure: exp, Confidence: asset.ConfidenceHigh,
		Evidence: asset.Evidence{Observed: obs}, Attributes: attrs,
	}
	a.Finalize()
	return a
}
