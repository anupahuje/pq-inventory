package asset

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
)

// FromPublicKey names a parsed public key. It accepts public keys only, by
// design: nothing in this package handles private keys.
func FromPublicKey(pub any) (alg string, bits int) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return RSA(k.N.BitLen()), k.N.BitLen()
	case *ecdsa.PublicKey:
		switch k.Curve.Params().BitSize {
		case 256:
			return ECDSAP256, 256
		case 384:
			return ECDSAP384, 384
		case 521:
			return ECDSAP521, 521
		}
		return "ECDSA-" + k.Curve.Params().Name, k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return Ed25519, 256
	case *ecdh.PublicKey:
		switch len(k.Bytes()) {
		case 32:
			return X25519, 256
		case 65:
			return ECDHP256, 256
		case 97:
			return ECDHP384, 384
		case 133:
			return ECDHP521, 521
		}
	case *mldsa.PublicKey:
		switch len(k.Bytes()) {
		case mldsa.MLDSA44PublicKeySize:
			return "ML-DSA-44", 0
		case mldsa.MLDSA65PublicKeySize:
			return "ML-DSA-65", 0
		case mldsa.MLDSA87PublicKeySize:
			return "ML-DSA-87", 0
		}
	}
	return "unknown", 0
}

// Fingerprint returns "SHA256:<hex>" of public key bytes (SPKI DER, SSH wire
// format, or an RFC 7638 JWK thumbprint input).
func Fingerprint(publicBytes []byte) string {
	h := sha256.Sum256(publicBytes)
	return "SHA256:" + hex.EncodeToString(h[:])
}
