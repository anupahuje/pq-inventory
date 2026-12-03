package external

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

// jwk holds only the public members of a JSON Web Key. Private members
// ("d", "p", "q", ...) are never decoded into memory as values.
type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Crv string `json:"crv"`
	N   string `json:"n"`
	E   string `json:"e"`
	X   string `json:"x"`
	Y   string `json:"y"`
	Pub string `json:"pub"` // AKP (ML-DSA) public key
}

var privateMembers = []string{"d", "p", "q", "dp", "dq", "qi", "k", "priv", "oth"}

type oidcConfig struct {
	Issuer      string   `json:"issuer"`
	JWKSURI     string   `json:"jwks_uri"`
	IDTokenAlgs []string `json:"id_token_signing_alg_values_supported"`
}

func (s *Scanner) getJSON(ctx context.Context, url string, v any) error {
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "pq-inventory")
	resp, err := s.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	return json.Unmarshal(body, v)
}

func (s *Scanner) scanJWKS(ctx context.Context, host string, exp asset.Exposure, emit func(asset.CryptoAsset)) error {
	var cfg oidcConfig
	jwksURL := ""
	if err := s.getJSON(ctx, "https://"+host+"/.well-known/openid-configuration", &cfg); err == nil && cfg.JWKSURI != "" {
		jwksURL = cfg.JWKSURI
	} else {
		jwksURL = "https://" + host + "/.well-known/jwks.json"
	}
	var raw struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := s.getJSON(ctx, jwksURL, &raw); err != nil {
		return err
	}
	for _, a := range JWKSAssets(jwksURL, raw.Keys, cfg.IDTokenAlgs, exp) {
		// Every service that accepts these tokens depends on these keys.
		a.AddTag(asset.TagWidelyDependedOn, "inferred: token issuer keys")
		if a.Product == "" {
			a.Product = "Token issuer " + valueOr(cfg.Issuer, "https://"+host)
		}
		emit(a)
	}
	return nil
}

// JWKSAssets turns raw JWKs into assets. Pure, so it is unit-tested,
// including that private members never reach the output.
func JWKSAssets(jwksURL string, keys []json.RawMessage, idTokenAlgs []string, exp asset.Exposure) []asset.CryptoAsset {
	var out []asset.CryptoAsset
	for i, rk := range keys {
		var k jwk
		if err := json.Unmarshal(rk, &k); err != nil {
			continue
		}
		var members map[string]json.RawMessage
		_ = json.Unmarshal(rk, &members)
		var leaked []string
		for _, m := range privateMembers {
			if _, ok := members[m]; ok {
				leaked = append(leaked, m)
			}
		}
		bits := 0
		if strings.EqualFold(k.Kty, "RSA") {
			if nb, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(k.N, "=")); err == nil {
				bits = new(big.Int).SetBytes(nb).BitLen()
			}
		}
		alg := asset.FromJWK(k.Kty, k.Crv, k.Alg, bits)
		kid := k.Kid
		if kid == "" {
			kid = fmt.Sprint(i)
		}
		attrs := map[string]string{"kid": kid, "kty": k.Kty}
		if k.Alg != "" {
			attrs["jwt_alg"] = k.Alg
		}
		if k.Use != "" {
			attrs["use"] = k.Use
		}
		if len(idTokenAlgs) > 0 {
			attrs["id_token_signing_algs"] = strings.Join(idTokenAlgs, ",")
		}
		observed := fmt.Sprintf("JWKS key %q is %s (alg %s).", kid, alg, valueOr(k.Alg, "unspecified"))
		if len(leaked) > 0 {
			// Report that private material is published, never the material.
			attrs["private_key_material_published"] = strings.Join(leaked, ",")
			observed += " WARNING: the JWKS publishes private key members (" + strings.Join(leaked, ",") + "). Values are not recorded. Rotate this key."
		}
		usage := asset.UsageTokenSigning
		if k.Use == "enc" {
			usage = asset.UsageKeyWrap
		}
		a := asset.CryptoAsset{
			Source: asset.SourceExternal, Location: jwksURL + "#" + kid, Usage: usage,
			Algorithm: alg, KeyBits: bits, Exposure: exp, Confidence: asset.ConfidenceHigh,
			Fingerprint: thumbprint(k), Attributes: attrs,
			Evidence: asset.Evidence{Observed: observed},
		}
		a.Finalize()
		out = append(out, a)
	}
	return out
}

func valueOr(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// thumbprint is the RFC 7638 JWK thumbprint (SHA-256) over public members.
func thumbprint(k jwk) string {
	var m map[string]string
	switch strings.ToUpper(k.Kty) {
	case "RSA":
		m = map[string]string{"e": k.E, "kty": k.Kty, "n": k.N}
	case "EC":
		m = map[string]string{"crv": k.Crv, "kty": k.Kty, "x": k.X, "y": k.Y}
	case "OKP":
		m = map[string]string{"crv": k.Crv, "kty": k.Kty, "x": k.X}
	case "AKP":
		m = map[string]string{"alg": k.Alg, "kty": k.Kty, "pub": k.Pub}
	default:
		return ""
	}
	b, _ := json.Marshal(m) // encoding/json sorts map keys, as RFC 7638 requires
	h := sha256.Sum256(b)
	return "SHA256:" + hex.EncodeToString(h[:])
}
