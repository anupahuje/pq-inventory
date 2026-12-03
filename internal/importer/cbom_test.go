package importer

import (
	"strings"
	"testing"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

// A CBOM in the shape other scanners write: algorithm components referenced
// by a certificate and a key, plus symmetric and hash algorithms to skip.
const thirdPartyCBOM = `{
  "bomFormat": "CycloneDX", "specVersion": "1.6",
  "components": [
    {"type": "cryptographic-asset", "bom-ref": "alg-rsa", "name": "RSA",
     "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "signature", "parameterSetIdentifier": "2048"}}},
    {"type": "cryptographic-asset", "bom-ref": "alg-ecdh", "name": "ECDH",
     "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "key-agree", "curve": "secp256r1"}},
     "evidence": {"occurrences": [{"location": "src/tls.c", "line": 42}, {"location": "src/vpn.c", "line": 7}]}},
    {"type": "cryptographic-asset", "bom-ref": "alg-mlkem", "name": "ML-KEM-768",
     "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "kem", "parameterSetIdentifier": "768"}}},
    {"type": "cryptographic-asset", "bom-ref": "alg-aes", "name": "AES-256-GCM",
     "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "ae"}}},
    {"type": "cryptographic-asset", "bom-ref": "alg-sha", "name": "SHA-256",
     "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "hash"}}},
    {"type": "cryptographic-asset", "bom-ref": "key-1", "name": "hsm signing key",
     "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": "public-key", "algorithmRef": "alg-rsa", "size": 3072}}},
    {"type": "cryptographic-asset", "bom-ref": "cert-1", "name": "vpn.example.com",
     "cryptoProperties": {"assetType": "certificate", "certificateProperties": {"subjectName": "CN=vpn.example.com", "issuerName": "CN=Example CA", "notValidAfter": "2027-05-01T00:00:00Z", "subjectPublicKeyRef": "alg-rsa"}}},
    {"type": "cryptographic-asset", "bom-ref": "proto-1", "name": "TLS",
     "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": "1.2"}}},
    {"type": "library", "name": "openssl", "version": "3.0.13"}
  ]
}`

func TestParseCBOM(t *testing.T) {
	assets, notes, err := Parse("scanner-output.json", []byte(thirdPartyCBOM))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]asset.CryptoAsset{}
	for _, a := range assets {
		if a.Source != asset.SourceImport || a.Confidence != asset.ConfidenceMedium || a.ID == "" {
			t.Errorf("bad asset %+v", a)
		}
		got[a.Location+" "+a.Algorithm] = a
	}
	for _, want := range []string{
		"cbom://scanner-output.json/alg-rsa RSA-2048",
		"src/tls.c ECDH-P256",
		"src/vpn.c ECDH-P256",
		"cbom://scanner-output.json/alg-mlkem ML-KEM-768",
		"cbom://scanner-output.json/key-1 RSA-3072",
		"cbom://scanner-output.json/cert-1 RSA-2048",
		"cbom://scanner-output.json/proto-1 TLS-1.2",
	} {
		if _, ok := got[want]; !ok {
			t.Errorf("missing %q; have %v", want, keys(got))
		}
	}
	if len(assets) != 7 {
		t.Errorf("got %d assets, want 7: %v", len(assets), keys(got))
	}
	c := got["cbom://scanner-output.json/cert-1 RSA-2048"]
	if c.Usage != asset.UsageCertificate || c.Attributes["subject"] != "CN=vpn.example.com" || !strings.HasPrefix(c.Attributes["not_after"], "2027-05-01") {
		t.Errorf("certificate: %+v", c)
	}
	if e := got["src/tls.c ECDH-P256"]; e.Usage != asset.UsageKeyExchange || e.Line != 42 {
		t.Errorf("ecdh: %+v", e)
	}
	if len(notes) != 1 || !strings.Contains(notes[0].Detail, "2 cryptographic assets are not public-key") {
		t.Errorf("notes: %v", notes)
	}
}

func keys(m map[string]asset.CryptoAsset) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestParseCBOMSniffedWithoutExtension(t *testing.T) {
	assets, _, err := Parse("upload", []byte(thirdPartyCBOM))
	if err != nil || len(assets) != 7 {
		t.Fatalf("%d assets, err %v", len(assets), err)
	}
}

func TestParseCBOMRefusesPrivateKey(t *testing.T) {
	doc := strings.Replace(thirdPartyCBOM, `"name": "hsm signing key"`, `"name": "-----BEGIN PRIVATE KEY-----MIIEsecretbytes"`, 1)
	assets, notes, err := Parse("x.json", []byte(doc))
	if err == nil || len(assets) != 0 {
		t.Fatalf("want refusal, got %d assets, err %v", len(assets), err)
	}
	for _, s := range append([]string{err.Error()}, notesText(notes)...) {
		if strings.Contains(s, "secretbytes") {
			t.Fatalf("message echoes key material: %q", s)
		}
	}
}

func notesText(ns []asset.Note) []string {
	var out []string
	for _, n := range ns {
		out = append(out, n.Detail)
	}
	return out
}

func TestParseCBOMErrors(t *testing.T) {
	for in, want := range map[string]string{
		`{"bomFormat": "SPDX"}`: "not a CycloneDX document",
		`{"bomFormat": `:        "not valid JSON",
	} {
		if _, _, err := Parse("x.json", []byte(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err %v, want %q", in, err, want)
		}
	}
}

// pq-inventory's own export carries the canonical algorithm, so a CBOM
// written by one install can be imported by another without loss.
func TestParseCBOMOwnExport(t *testing.T) {
	doc := `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
	 {"type":"cryptographic-asset","bom-ref":"a1","name":"certificate CN=x","cryptoProperties":{"assetType":"certificate","certificateProperties":{"subjectName":"CN=x","certificateFormat":"X.509"}},
	  "evidence":{"occurrences":[{"location":"x.example.com:443"}]},
	  "properties":[{"name":"pq-inventory:usage","value":"certificate"},{"name":"pq-inventory:algorithm","value":"ECDSA-P256"},{"name":"pq-inventory:exposure","value":"internet"},{"name":"pq-inventory:public_key_fingerprint","value":"SHA256:abcd"}]}]}`
	assets, _, err := Parse("export.json", []byte(doc))
	if err != nil || len(assets) != 1 {
		t.Fatalf("%d assets, err %v", len(assets), err)
	}
	a := assets[0]
	if a.Algorithm != "ECDSA-P256" || a.Usage != asset.UsageCertificate || a.Exposure != asset.ExposureInternet || a.Fingerprint != "SHA256:abcd" || a.Location != "x.example.com:443" {
		t.Errorf("%+v", a)
	}
}
