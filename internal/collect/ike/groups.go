package ike

import (
	"crypto/ecdh"
	"crypto/rand"
	"fmt"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

type groupKind int

const (
	kindMODP groupKind = iota
	kindECP
	kindCurve
	kindMLKEM
)

// Group is one IKEv2 Key Exchange Method (Transform Type 4).
type Group struct {
	// ID is the IANA Transform Type 4 identifier.
	ID uint16
	// Name is the keyword used by strongSwan and most vendors' documentation.
	Name string
	// Algorithm is the canonical pq-inventory name (asset.Normalize).
	Algorithm string
	// Bits is the modulus size for MODP groups, else 0.
	Bits int
	// Deprecated is the RFC 8247 section 2.4 status when it is MUST NOT or
	// SHOULD NOT, else "".
	Deprecated string
	// Ref is the defining document.
	Ref string

	kind  groupKind
	keLen int // initiator KE data length in octets
	mlkK  int // ML-KEM module rank
}

// PostQuantum reports whether the group is a post-quantum KEM.
func (g Group) PostQuantum() bool { return g.kind == kindMLKEM }

// groups is the table of key exchange methods the probe knows.
//
// Sources:
//   - 1, 2: RFC 7296 Appendix B (originally RFC 2409 6.1, 6.2). KE data is
//     the size of the modulus (RFC 7296 3.4).
//   - 5, 14-18: RFC 3526.
//   - 19-21: RFC 5903. KE data is x||y, each coordinate padded to the field
//     size (32, 48, 66 octets), with no 0x04 prefix (RFC 5903 section 7).
//   - 22-24: RFC 5114 sections 2.1-2.3.
//   - 31, 32: RFC 8031 (32 and 56 octets).
//   - 35-37: draft-ietf-ipsecme-ikev2-mlkem-09 (in the RFC Editor queue on
//     2026-12-03, not yet an RFC; the IANA registry already lists 35, 36 and
//     37 with that reference). Initiator KE data is the ML-KEM encapsulation
//     key: 800, 1184 and 1568 octets.
//   - Deprecation: RFC 8247 section 2.4 (group 1 MUST NOT, 2 and 5 SHOULD
//     NOT, 22 MUST NOT, 23 and 24 SHOULD NOT). NSA PP-26-4956 names IKE
//     groups 22-24 as deprecated DH options to remove.
var groups = []Group{
	{ID: 1, Name: "modp768", Bits: 768, Deprecated: "MUST NOT", Ref: "RFC 7296 B.1", kind: kindMODP, keLen: 96},
	{ID: 2, Name: "modp1024", Bits: 1024, Deprecated: "SHOULD NOT", Ref: "RFC 7296 B.2", kind: kindMODP, keLen: 128},
	{ID: 5, Name: "modp1536", Bits: 1536, Deprecated: "SHOULD NOT", Ref: "RFC 3526", kind: kindMODP, keLen: 192},
	{ID: 14, Name: "modp2048", Bits: 2048, Ref: "RFC 3526", kind: kindMODP, keLen: 256},
	{ID: 15, Name: "modp3072", Bits: 3072, Ref: "RFC 3526", kind: kindMODP, keLen: 384},
	{ID: 16, Name: "modp4096", Bits: 4096, Ref: "RFC 3526", kind: kindMODP, keLen: 512},
	{ID: 17, Name: "modp6144", Bits: 6144, Ref: "RFC 3526", kind: kindMODP, keLen: 768},
	{ID: 18, Name: "modp8192", Bits: 8192, Ref: "RFC 3526", kind: kindMODP, keLen: 1024},
	{ID: 19, Name: "ecp256", Ref: "RFC 5903", kind: kindECP, keLen: 64},
	{ID: 20, Name: "ecp384", Ref: "RFC 5903", kind: kindECP, keLen: 96},
	{ID: 21, Name: "ecp521", Ref: "RFC 5903", kind: kindECP, keLen: 132},
	{ID: 22, Name: "modp1024s160", Bits: 1024, Deprecated: "MUST NOT", Ref: "RFC 5114 2.1", kind: kindMODP, keLen: 128},
	{ID: 23, Name: "modp2048s224", Bits: 2048, Deprecated: "SHOULD NOT", Ref: "RFC 5114 2.2", kind: kindMODP, keLen: 256},
	{ID: 24, Name: "modp2048s256", Bits: 2048, Deprecated: "SHOULD NOT", Ref: "RFC 5114 2.3", kind: kindMODP, keLen: 256},
	{ID: 31, Name: "curve25519", Ref: "RFC 8031", kind: kindCurve, keLen: 32},
	{ID: 32, Name: "curve448", Ref: "RFC 8031", kind: kindCurve, keLen: 56},
	{ID: 35, Name: "mlkem512", Ref: "draft-ietf-ipsecme-ikev2-mlkem-09", kind: kindMLKEM, keLen: 800, mlkK: 2},
	{ID: 36, Name: "mlkem768", Ref: "draft-ietf-ipsecme-ikev2-mlkem-09", kind: kindMLKEM, keLen: 1184, mlkK: 3},
	{ID: 37, Name: "mlkem1024", Ref: "draft-ietf-ipsecme-ikev2-mlkem-09", kind: kindMLKEM, keLen: 1568, mlkK: 4},
}

func init() {
	for i := range groups {
		g := &groups[i]
		name := g.Name
		if g.kind == kindECP {
			// asset.Normalize maps a bare "ecp256" to the signature name
			// ECDSA-P256; in IKE the group is used for ECDH.
			name = "ecdhp" + g.Name[3:]
		}
		g.Algorithm = asset.Normalize(name, 0)
	}
}

// LookupGroup returns the group with the given IANA identifier.
func LookupGroup(id uint16) (Group, bool) {
	for _, g := range groups {
		if g.ID == id {
			return g, true
		}
	}
	return Group{}, false
}

// DefaultGroups is the probe order. Groups that gateways most often accept
// come first, so an unreachable or filtered host is given up on quickly.
// ML-KEM-768 and ML-KEM-1024 are not offered alone in IKE_SA_INIT by
// default: the ML-KEM draft (section 2.1) says not to do so over UDP when
// the path MTU is unknown. They are probed as RFC 9370 additional key
// exchanges instead. Set Options.LargeMLKEMInit to offer them alone too.
var DefaultGroups = []uint16{14, 19, 20, 21, 15, 16, 31, 2, 5, 1, 17, 18, 32, 22, 23, 24, 35}

// hybridKEMs are the ADDKE1 methods tried in the second pass.
var hybridKEMs = []uint16{36, 37}

// HybridName is the canonical name of an RFC 9370 key exchange made of a
// classical group in IKE_SA_INIT plus one ML-KEM additional key exchange,
// e.g. "ECDH-P384+ML-KEM-1024". It is not the same construction as the TLS
// hybrids (X25519MLKEM768 and so on), so it does not reuse their names.
func HybridName(base, kem Group) string { return base.Algorithm + "+" + kem.Algorithm }

// keyExchangeData returns initiator KE payload data for the group. The
// values are well-formed, because gateways validate them before answering:
// a real ephemeral public key for the elliptic curves (the private key is
// dropped at once; the probe never completes a key exchange), a value in
// range for MODP groups, and a correctly encoded ML-KEM encapsulation key.
func keyExchangeData(g Group) ([]byte, error) {
	switch g.kind {
	case kindECP:
		var c ecdh.Curve
		switch g.ID {
		case 19:
			c = ecdh.P256()
		case 20:
			c = ecdh.P384()
		default:
			c = ecdh.P521()
		}
		k, err := c.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return k.PublicKey().Bytes()[1:], nil // drop the 0x04 prefix
	case kindCurve:
		if g.ID == 31 {
			k, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				return nil, err
			}
			return k.PublicKey().Bytes(), nil
		}
		// X448 accepts any 56-octet string as a public value (RFC 7748 5).
		b := make([]byte, g.keLen)
		_, err := rand.Read(b)
		return b, err
	case kindMODP:
		// Every prime in the table has its top bit set, so clearing the top
		// bit of a random string gives 1 < y < p-1 (RFC 6989 2.1 range check).
		// For groups 22-24 the value is not in the prime-order subgroup; a
		// gateway that runs the RFC 6989 2.2 test rejects it, which the
		// probe reports as inconclusive rather than as "not accepted".
		b := make([]byte, g.keLen)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		b[0] &= 0x7f
		b[len(b)-1] |= 0x02
		return b, nil
	case kindMLKEM:
		return mlkemEncapsulationKey(g.mlkK)
	}
	return nil, fmt.Errorf("ike: unknown group %d", g.ID)
}

// mlkemEncapsulationKey returns a syntactically valid ML-KEM encapsulation
// key (FIPS 203 section 7.2 input check: every 12-bit coefficient is below
// q = 3329): k polynomials of 256 coefficients in ByteEncode12 form,
// followed by the 32-octet seed rho. Random octets would fail that check
// and a responder would answer with an error instead of its policy.
func mlkemEncapsulationKey(k int) ([]byte, error) {
	const q = 3329
	out := make([]byte, 0, 384*k+32)
	buf := make([]byte, 2)
	coeff := func() (uint16, error) {
		for {
			if _, err := rand.Read(buf); err != nil {
				return 0, err
			}
			if v := (uint16(buf[0]) | uint16(buf[1])<<8) & 0x0fff; v < q {
				return v, nil
			}
		}
	}
	for i := 0; i < k*128; i++ {
		a, err := coeff()
		if err != nil {
			return nil, err
		}
		b, err := coeff()
		if err != nil {
			return nil, err
		}
		out = append(out, byte(a), byte(a>>8)|byte(b<<4), byte(b>>4))
	}
	rho := make([]byte, 32)
	if _, err := rand.Read(rho); err != nil {
		return nil, err
	}
	return append(out, rho...), nil
}
