package report

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
	"github.com/mvdmanish4/pq-inventory/internal/fix"
	"github.com/mvdmanish4/pq-inventory/internal/policy"
)

// sampleReport covers every usage and both file and network locations.
func sampleReport(t *testing.T) *Report {
	t.Helper()
	mk := func(src asset.Source, loc string, u asset.Usage, alg string, attrs map[string]string) asset.CryptoAsset {
		a := asset.CryptoAsset{Source: src, Location: loc, Usage: u, Algorithm: alg, Exposure: asset.ExposureInternet,
			Confidence: asset.ConfidenceHigh, Attributes: attrs, Evidence: asset.Evidence{Observed: "observed"}}
		a.Finalize()
		return a
	}
	file := mk(asset.SourceRepo, "auth/token.py:42", asset.UsageTokenSigning, "RSA-2048", nil)
	file.Path, file.Line = "auth/token.py", 42
	assets := []asset.CryptoAsset{
		mk(asset.SourceExternal, "h.example.test:443", asset.UsageKeyExchange, "X25519MLKEM768", map[string]string{"role": "negotiated"}),
		mk(asset.SourceExternal, "h.example.test:443", asset.UsageKeyExchange, "X25519", map[string]string{"role": "accepted"}),
		mk(asset.SourceExternal, "h.example.test:443", asset.UsageCertificate, "ECDSA-P256",
			map[string]string{"chain_position": "leaf", "subject": "CN=h.example.test", "issuer": "CN=CA", "not_after": "2027-01-01"}),
		mk(asset.SourceExternal, "h.example.test:443", asset.UsageProtocol, "TLS-1.2", nil),
		mk(asset.SourceExternal, "ssh://h.example.test:22", asset.UsageHostKey, "Ed25519", nil),
		mk(asset.SourceGCP, "projects/p/locations/l/keyRings/r/cryptoKeys/k", asset.UsageKeyWrap, "RSA-4096", nil),
		mk(asset.SourceGCP, "projects/p/locations/l/keyRings/r/cryptoKeys/m", asset.UsageSignature, "ML-DSA-65", nil),
		mk(asset.SourceGitHub, "github:o/r/.github/workflows/release.yml:3", asset.UsageCodeSigning, "brand-new-alg", nil),
		file,
	}
	prof, err := policy.Load("interim-2026-12")
	if err != nil {
		t.Fatal(err)
	}
	book, err := fix.Load()
	if err != nil {
		t.Fatal(err)
	}
	return Build("test", prof, map[string]string{"domains": "1"}, policy.Evaluate(prof, assets, book.For), nil, time.Second)
}

func compile(t *testing.T, main string, extra ...string) *jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	load := func(name string) any {
		f, err := os.Open(filepath.Join("testdata", "schema", name))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		doc, err := jsonschema.UnmarshalJSON(f)
		if err != nil {
			t.Fatal(err)
		}
		return doc
	}
	for _, e := range extra {
		if err := c.AddResource("http://cyclonedx.org/schema/"+e, load(e)); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.AddResource("file:///"+main, load(main)); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile("file:///" + main)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func validate(t *testing.T, s *jsonschema.Schema, out []byte) {
	t.Helper()
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(doc); err != nil {
		t.Fatalf("schema validation failed: %v", err)
	}
}

func TestSARIFValidatesAgainstSchema(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteSARIF(&buf, sampleReport(t)); err != nil {
		t.Fatal(err)
	}
	validate(t, compile(t, "sarif-schema-2.1.0.json"), buf.Bytes())
	if !bytes.Contains(buf.Bytes(), []byte(`"uri": "auth/token.py"`)) {
		t.Error("file findings should point at their file")
	}
}

func TestCBOMValidatesAgainstSchema(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteCBOM(&buf, sampleReport(t)); err != nil {
		t.Fatal(err)
	}
	validate(t, compile(t, "bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"), buf.Bytes())
	if !bytes.Contains(buf.Bytes(), []byte(`"nistQuantumSecurityLevel": 3`)) {
		t.Error("ML-DSA-65 should be NIST level 3")
	}
}

func TestMarkdownAndJSONWellFormed(t *testing.T) {
	r := sampleReport(t)
	var md, js bytes.Buffer
	if err := WriteMarkdown(&md, r); err != nil {
		t.Fatal(err)
	}
	if err := WriteJSON(&js, r); err != nil {
		t.Fatal(err)
	}
	if _, err := jsonschema.UnmarshalJSON(bytes.NewReader(js.Bytes())); err != nil {
		t.Fatalf("inventory.json is not valid JSON: %v", err)
	}
	for _, f := range r.Findings {
		if f.Fix == nil || f.Classification.Status == "" || f.Rank == 0 {
			t.Fatalf("finding without status, rank or fix: %+v", f)
		}
	}
}

func TestSchemaRejectsInvalid(t *testing.T) {
	s := compile(t, "bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json")
	doc, _ := jsonschema.UnmarshalJSON(bytes.NewReader([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"cryptographic-asset","name":"x","cryptoProperties":{"assetType":"bogus"}}]}`)))
	if s.Validate(doc) == nil {
		t.Fatal("validator accepted an invalid CBOM; the schema tests are not checking anything")
	}
}
