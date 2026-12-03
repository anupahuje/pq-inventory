package report

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
	"github.com/mvdmanish4/pq-inventory/internal/collect/external"
	"github.com/mvdmanish4/pq-inventory/internal/fix"
	"github.com/mvdmanish4/pq-inventory/internal/policy"
)

// Writers lists every output format. New reporters must be added here so the
// no-secrets test covers them.
var Writers = map[string]func(io.Writer, *Report) error{
	"markdown": WriteMarkdown,
	"json":     WriteJSON,
	"sarif":    WriteSARIF,
	"cbom":     WriteCBOM,
}

func b64(n *big.Int) string { return base64.RawURLEncoding.EncodeToString(n.Bytes()) }

// TestNoPrivateKeyMaterialInAnyOutput feeds real private key material through
// the pipeline (a JWKS that publishes its private members, and a collector
// bug that puts a PEM private key into evidence) and checks that no output
// contains any of it.
func TestNoPrivateKeyMaterialInAnyOutput(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	secrets := []string{
		b64(key.D), b64(key.Primes[0]), b64(key.Primes[1]),
		base64.StdEncoding.EncodeToString(der)[:64],
		strings.Split(pemKey, "\n")[1],
	}

	jwk := map[string]string{"kty": "RSA", "kid": "leaky", "alg": "RS256", "n": b64(key.N), "e": "AQAB",
		"d": b64(key.D), "p": b64(key.Primes[0]), "q": b64(key.Primes[1])}
	raw, _ := json.Marshal(jwk)
	assets := external.JWKSAssets("https://example.test/jwks", []json.RawMessage{raw}, nil, asset.ExposureInternet)

	buggy := asset.CryptoAsset{Source: asset.SourceRepo, Location: "keys/server.pem:1", Usage: asset.UsageSignature,
		Algorithm: "RSA-2048", Evidence: asset.Evidence{Observed: "found " + pemKey},
		Attributes: map[string]string{"snippet": pemKey}}
	buggy.Finalize()
	assets = append(assets, buggy)

	prof, err := policy.Load("interim-2026-12")
	if err != nil {
		t.Fatal(err)
	}
	book, err := fix.Load()
	if err != nil {
		t.Fatal(err)
	}
	r := Build("test", prof, map[string]string{"domains": "1"}, policy.Evaluate(prof, assets, book.For), nil, time.Second)

	for name, w := range Writers {
		var buf bytes.Buffer
		if err := w(&buf, r); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		out := buf.String()
		for _, s := range secrets {
			if strings.Contains(out, s) {
				t.Errorf("%s output contains private key material %q…", name, s[:16])
			}
		}
		if strings.Contains(out, "BEGIN PRIVATE KEY") {
			t.Errorf("%s output contains a PEM private key block", name)
		}
		if !strings.Contains(out, "private_key_material_published") && name == "json" {
			t.Errorf("%s output should flag the leaky JWKS by member name", name)
		}
	}
}
