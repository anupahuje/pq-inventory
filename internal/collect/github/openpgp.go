package github

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

// The GitHub API returns no algorithm for GPG keys, only "public_key": the
// base64 of the OpenPGP public-key packet. This file reads just enough of
// that packet (RFC 4880 / RFC 9580 section 5.5.2) to name the algorithm and
// size. It never needs, or sees, private material.

func decodeB64(s string) ([]byte, error) {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, s)
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
}

func gpgFingerprint(b64 string) string {
	b, err := decodeB64(b64)
	if err != nil || len(b) == 0 {
		return ""
	}
	return asset.Fingerprint(b)
}

// parseOpenPGPPublicKey returns the canonical algorithm name and key size of
// a base64 public-key or public-subkey packet (with or without its header).
func parseOpenPGPPublicKey(b64 string) (string, int, error) {
	if strings.TrimSpace(b64) == "" {
		return "", 0, errors.New("no public_key in API response")
	}
	b, err := decodeB64(b64)
	if err != nil {
		return "", 0, errors.New("public_key is not base64")
	}
	body, err := packetBody(b)
	if err != nil {
		return "", 0, err
	}
	return keyPacketAlgorithm(body)
}

// packetBody strips the packet header if there is one.
func packetBody(b []byte) ([]byte, error) {
	if len(b) < 2 {
		return nil, errors.New("packet too short")
	}
	if b[0]&0x80 == 0 {
		// No header: the body starts with the version octet.
		return b, nil
	}
	var tag byte
	var off, n int
	if b[0]&0x40 != 0 { // new format
		tag = b[0] & 0x3f
		switch l := int(b[1]); {
		case l < 192:
			off, n = 2, l
		case l < 224:
			if len(b) < 3 {
				return nil, errors.New("packet too short")
			}
			off, n = 3, ((l-192)<<8)+int(b[2])+192
		case l == 255:
			if len(b) < 6 {
				return nil, errors.New("packet too short")
			}
			off, n = 6, int(binary.BigEndian.Uint32(b[2:6]))
		default:
			return nil, errors.New("partial-length key packet not supported")
		}
	} else { // old format
		tag = (b[0] >> 2) & 0x0f
		switch b[0] & 0x03 {
		case 0:
			off, n = 2, int(b[1])
		case 1:
			if len(b) < 3 {
				return nil, errors.New("packet too short")
			}
			off, n = 3, int(binary.BigEndian.Uint16(b[1:3]))
		case 2:
			if len(b) < 5 {
				return nil, errors.New("packet too short")
			}
			off, n = 5, int(binary.BigEndian.Uint32(b[1:5]))
		default:
			off, n = 1, len(b)-1
		}
	}
	if tag != 6 && tag != 14 {
		return nil, fmt.Errorf("not a public-key packet (tag %d)", tag)
	}
	if off > len(b) {
		return nil, errors.New("packet too short")
	}
	end := min(off+n, len(b))
	return b[off:end], nil
}

// Curve OIDs (RFC 9580 section 9.2), hex of the OID body.
var curveOIDs = map[string]string{
	"2a8648ce3d030107":     "P256",
	"2b81040022":           "P384",
	"2b81040023":           "P521",
	"2b06010401da470f01":   "Ed25519",
	"2b060104019755010501": "Curve25519",
	"2b6571":               "Ed448",
	"2b656f":               "X448",
	"2b2403030208010107":   "brainpoolP256r1",
	"2b240303020801010b":   "brainpoolP384r1",
	"2b240303020801010d":   "brainpoolP512r1",
}

func keyPacketAlgorithm(body []byte) (string, int, error) {
	if len(body) < 6 {
		return "", 0, errors.New("key packet too short")
	}
	var algID byte
	var material []byte
	switch v := body[0]; v {
	case 2, 3:
		if len(body) < 8 {
			return "", 0, errors.New("key packet too short")
		}
		algID, material = body[7], body[8:]
	case 4:
		algID, material = body[5], body[6:]
	case 5, 6:
		if len(body) < 10 {
			return "", 0, errors.New("key packet too short")
		}
		algID, material = body[5], body[10:]
	default:
		return "", 0, fmt.Errorf("unsupported key packet version %d", v)
	}
	mpiBits := func() int {
		if len(material) < 2 {
			return 0
		}
		return int(binary.BigEndian.Uint16(material[:2]))
	}
	curve := func() string {
		if len(material) < 1 || int(material[0]) == 0 || int(material[0]) == 0xff || len(material) < 1+int(material[0]) {
			return ""
		}
		return curveOIDs[hex.EncodeToString(material[1:1+int(material[0])])]
	}
	switch algID {
	case 1, 2, 3: // RSA
		bits := mpiBits()
		return asset.RSA(bits), bits, nil
	case 17: // DSA
		bits := mpiBits()
		return asset.Normalize("dsa", bits), bits, nil
	case 16, 20: // Elgamal (encryption only)
		return "ElGamal", mpiBits(), nil
	case 19: // ECDSA
		switch c := curve(); c {
		case "P256":
			return asset.ECDSAP256, 256, nil
		case "P384":
			return asset.ECDSAP384, 384, nil
		case "P521":
			return asset.ECDSAP521, 521, nil
		case "":
			return "ECDSA", 0, nil
		default:
			return "ECDSA-" + c, 0, nil
		}
	case 18: // ECDH
		switch c := curve(); c {
		case "P256":
			return asset.ECDHP256, 256, nil
		case "P384":
			return asset.ECDHP384, 384, nil
		case "P521":
			return asset.ECDHP521, 521, nil
		case "Curve25519":
			return asset.X25519, 256, nil
		case "X448":
			return asset.X448, 448, nil
		case "":
			return "ECDH", 0, nil
		default:
			return "ECDH-" + c, 0, nil
		}
	case 22: // EdDSA (legacy, RFC 4880bis)
		if curve() == "Ed448" {
			return asset.Ed448, 456, nil
		}
		return asset.Ed25519, 256, nil
	case 25:
		return asset.X25519, 256, nil
	case 26:
		return asset.X448, 448, nil
	case 27:
		return asset.Ed25519, 256, nil
	case 28:
		return asset.Ed448, 456, nil
	// Composite post-quantum code points from draft-ietf-openpgp-pqc. These
	// are draft assignments and may change before publication.
	case 30:
		return "ML-DSA-65", 0, nil
	case 31:
		return "ML-DSA-87", 0, nil
	case 35:
		return "ML-KEM-768", 0, nil
	case 36:
		return "ML-KEM-1024", 0, nil
	}
	return "", 0, fmt.Errorf("unknown OpenPGP public-key algorithm %d", algID)
}
