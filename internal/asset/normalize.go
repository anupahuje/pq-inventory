package asset

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Canonical names used across the tool. Profiles match on these.
const (
	ECDSAP256 = "ECDSA-P256"
	ECDSAP384 = "ECDSA-P384"
	ECDSAP521 = "ECDSA-P521"
	ECDHP256  = "ECDH-P256"
	ECDHP384  = "ECDH-P384"
	ECDHP521  = "ECDH-P521"
	X25519    = "X25519"
	X448      = "X448"
	Ed25519   = "Ed25519"
	Ed448     = "Ed448"
	Secp256k1 = "ECDSA-secp256k1"
	// ECDHSecp256k1 is key agreement on the same curve.
	ECDHSecp256k1 = "ECDH-secp256k1"

	X25519MLKEM768     = "X25519MLKEM768"
	SecP256r1MLKEM768  = "SecP256r1MLKEM768"
	SecP384r1MLKEM1024 = "SecP384r1MLKEM1024"
	X25519Kyber768     = "X25519Kyber768Draft00"
	SNTRUP761X25519    = "sntrup761x25519"
	MLKEM768X25519SSH  = "mlkem768x25519"
)

// RSA returns "RSA-<bits>", or "RSA" when the size is unknown.
func RSA(bits int) string {
	if bits <= 0 {
		return "RSA"
	}
	return fmt.Sprintf("RSA-%d", bits)
}

var nonAlnum = regexp.MustCompile(`[^a-z0-9]`)
var trailingDigits = regexp.MustCompile(`(\d+)$`)

// Normalize maps a raw algorithm name, as seen in configs, APIs or protocol
// messages, to the canonical name. bits is used for RSA, DSA and DH when the
// name itself carries no size. Unknown names are returned unchanged.
func Normalize(raw string, bits int) string {
	k := nonAlnum.ReplaceAllString(strings.ToLower(strings.TrimSpace(raw)), "")
	switch k {
	case "p256", "secp256r1", "prime256v1", "nistp256", "ecdsap256", "es256",
		"ecdsasha2nistp256", "ecp256", "ecsignp256sha256":
		return ECDSAP256
	case "p384", "secp384r1", "nistp384", "ecdsap384", "es384", "ecdsasha2nistp384", "ecp384", "ecsignp384sha384":
		return ECDSAP384
	case "p521", "secp521r1", "nistp521", "ecdsap521", "es512", "ecdsasha2nistp521", "ecp521":
		return ECDSAP521
	case "ecdhp256", "curvep256", "ecdhsha2nistp256":
		return ECDHP256
	case "ecdhp384", "curvep384", "ecdhsha2nistp384":
		return ECDHP384
	case "ecdhp521", "curvep521", "ecdhsha2nistp521":
		return ECDHP521
	case "x25519", "curve25519", "curve25519sha256", "curve25519sha256libsshorg":
		return X25519
	case "x448", "curve448", "curve448sha512":
		return X448
	case "ed25519", "eddsa", "sshed25519", "skssh25519openssh", "skssh25519opensshcom", "sked25519":
		return Ed25519
	case "ed448", "sshed448":
		return Ed448
	case "secp256k1", "es256k", "ecsignsecp256k1sha256":
		return Secp256k1
	case "x25519mlkem768", "mlkem768x25519", "mlkem768x25519sha256":
		if strings.HasPrefix(k, "mlkem") {
			return MLKEM768X25519SSH
		}
		return X25519MLKEM768
	case "secp256r1mlkem768", "p256mlkem768":
		return SecP256r1MLKEM768
	case "secp384r1mlkem1024", "p384mlkem1024":
		return SecP384r1MLKEM1024
	case "x25519kyber768draft00", "x25519kyber768":
		return X25519Kyber768
	case "sntrup761x25519sha512", "sntrup761x25519sha512opensshcom", "sntrup761x25519":
		return SNTRUP761X25519
	case "xwing", "kemxwing":
		return "X-Wing"
	case "mlkem512", "kyber512":
		return "ML-KEM-512"
	case "mlkem768", "kyber768":
		return "ML-KEM-768"
	case "mlkem1024", "kyber1024":
		return "ML-KEM-1024"
	case "mldsa44", "dilithium2":
		return "ML-DSA-44"
	case "mldsa65", "dilithium3":
		return "ML-DSA-65"
	case "mldsa87", "dilithium5":
		return "ML-DSA-87"
	case "bls12381", "bls12381g1", "bls12381g2", "bls":
		return "BLS12-381"
	case "bn254", "bn256", "altbn128", "bn128":
		return "BN254"
	// IKE MODP groups (RFC 7296 Appendix B, RFC 3526), by strongSwan keyword.
	case "modp768", "modp1024", "modp1536", "modp2048", "modp3072", "modp4096", "modp6144", "modp8192":
		return "DH-" + strings.TrimPrefix(k, "modp")
	// RFC 5114 MODP groups with a prime-order subgroup (IKE groups 22-24),
	// named DH-<modulus bits>-<subgroup bits>. RFC 8247 2.4: MUST NOT / SHOULD NOT.
	case "modp1024s160", "dh1024160", "ikegroup22":
		return "DH-1024-160"
	case "modp2048s224", "dh2048224", "ikegroup23":
		return "DH-2048-224"
	case "modp2048s256", "dh2048256", "ikegroup24":
		return "DH-2048-256"
	case "lms", "hsslms":
		return "LMS"
	case "xmss", "xmssmt":
		return "XMSS"
	}
	switch {
	case strings.HasPrefix(k, "slhdsa"), strings.HasPrefix(k, "sphincs"):
		return "SLH-DSA"
	case strings.HasPrefix(k, "rsa"), strings.HasPrefix(k, "sshrsa"),
		k == "rs256", k == "rs384", k == "rs512", k == "ps256", k == "ps384", k == "ps512":
		if bits == 0 {
			if m := trailingDigits.FindString(strings.TrimPrefix(k, "sshrsa")); m != "" {
				if n, _ := strconv.Atoi(m); n >= 512 && n%256 == 0 {
					bits = n
				}
			}
		}
		return RSA(bits)
	case strings.HasPrefix(k, "dsa"), k == "sshdss":
		if bits > 0 {
			return fmt.Sprintf("DSA-%d", bits)
		}
		return "DSA"
	case strings.HasPrefix(k, "ffdhe"), strings.HasPrefix(k, "dh"), strings.HasPrefix(k, "diffiehellmangroup"):
		if bits == 0 {
			bits = dhBits(k)
		}
		if bits > 0 {
			return fmt.Sprintf("DH-%d", bits)
		}
		return "DH"
	}
	return raw
}

// SSH diffie-hellman group sizes from RFC 4253 / RFC 8268.
func dhBits(k string) int {
	switch {
	case strings.Contains(k, "group1sha"):
		return 1024
	case strings.Contains(k, "group14"):
		return 2048
	case strings.Contains(k, "group15"):
		return 3072
	case strings.Contains(k, "group16"):
		return 4096
	case strings.Contains(k, "group17"):
		return 6144
	case strings.Contains(k, "group18"):
		return 8192
	case strings.HasPrefix(k, "ffdhe"):
		n, _ := strconv.Atoi(strings.TrimPrefix(k, "ffdhe"))
		return n
	}
	return 0
}

// FromJWK maps a JWK's kty/crv/alg to a canonical name. bits is the RSA
// modulus size when kty is RSA.
func FromJWK(kty, crv, alg string, bits int) string {
	switch strings.ToUpper(kty) {
	case "RSA":
		return RSA(bits)
	case "EC":
		if crv != "" {
			return Normalize(crv, 0)
		}
		return Normalize(alg, 0)
	case "OKP":
		switch crv {
		case "Ed25519":
			return Ed25519
		case "Ed448":
			return Ed448
		case "X25519":
			return X25519
		case "X448":
			return X448
		}
	case "AKP": // draft-ietf-cose-dilithium: ML-DSA keys
		return Normalize(alg, 0)
	}
	if alg != "" {
		return Normalize(alg, bits)
	}
	return "unknown"
}
