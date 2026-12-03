package importer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
	"github.com/mvdmanish4/pq-inventory/internal/connector"
)

func selfSigned(t *testing.T, key any, pub any, cn string) string {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func csvCell(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }

func TestTemplatesParseCleanly(t *testing.T) {
	for _, f := range []string{"import-wifi.csv", "import-appliances.csv"} {
		data, err := os.ReadFile(filepath.Join("..", "..", "templates", f))
		if err != nil {
			t.Fatal(err)
		}
		assets, notes, err := Parse(f, data)
		if err != nil || len(notes) != 0 || len(assets) < 5 {
			t.Errorf("%s: %d assets, notes %v, err %v", f, len(assets), notes, err)
		}
		for _, a := range assets {
			if a.Source != asset.SourceImport || a.Confidence != asset.ConfidenceMedium || a.ID == "" {
				t.Errorf("%s: bad asset %+v", f, a)
			}
			if asset.Family(a.Algorithm) == "unknown" {
				t.Errorf("%s: algorithm %q of %q was not normalized", f, a.Algorithm, a.Attributes["name"])
			}
		}
	}
}

func TestParseCSV(t *testing.T) {
	in := "\xef\xbb\xbf# a comment\n" +
		"System_Type, Name ,product,version,location,usage,algorithm,key_bits,exposure,tags,notes\n" +
		"wifi,office RADIUS,FreeRADIUS,3.2,radius.example.com,certificate,rsa,2048,internal,\"critical, widely-depended-on\",EAP-TLS\n" +
		"ipsec,tunnel a,,,,,secp256r1,,,,\n" +
		",,,,,,,,,,\n" +
		"hsm,root key,Example HSM,7,,,ML-DSA-87,,,,\n" +
		"toaster,bad type,,,,,RSA,2048,,,\n" +
		"wifi,no algorithm,,,,,,,,,\n" +
		"wifi,bad tag,,,,,RSA,2048,,urgent,\n" +
		"ipsec,tunnel a,,,,,P-256,,,,\n"
	assets, notes, err := Parse("systems.csv", []byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 3 {
		t.Fatalf("assets = %d, want 3: %+v", len(assets), assets)
	}
	a := assets[0]
	if a.Algorithm != "RSA-2048" || a.KeyBits != 2048 || a.Usage != asset.UsageCertificate || a.Exposure != asset.ExposureInternal ||
		a.Location != "radius.example.com" || a.Product != "FreeRADIUS 3.2" ||
		a.Attributes["system_type"] != "wifi" || a.Attributes["product_version"] != "FreeRADIUS 3.2" || a.Attributes["notes"] != "EAP-TLS" {
		t.Errorf("row 1 = %+v", a)
	}
	if strings.Join(a.Tags, ",") != "critical,widely-depended-on" {
		t.Errorf("tags = %v", a.Tags)
	}
	if asset.SystemType(a) != asset.SystemWiFi {
		t.Errorf("SystemType = %s", asset.SystemType(a))
	}
	b := assets[1]
	if b.Algorithm != "ECDSA-P256" || b.Usage != asset.UsageKeyExchange || b.Location != "import://ipsec/tunnel a" || b.Exposure != asset.ExposureUnknown {
		t.Errorf("row 2 = %+v", b)
	}
	if assets[2].Algorithm != "ML-DSA-87" || assets[2].Usage != asset.UsageSignature {
		t.Errorf("row 3 = %+v", assets[2])
	}
	if len(notes) != 4 {
		t.Fatalf("notes = %d, want 4: %v", len(notes), notes)
	}
	for i, want := range []string{"unknown system_type", "give an algorithm", "unknown tag", "same system"} {
		if !strings.Contains(notes[i].Detail, want) {
			t.Errorf("note %d = %q, want it to mention %q", i, notes[i].Detail, want)
		}
	}
}

func TestParseYAML(t *testing.T) {
	in := `
systems:
  - system_type: vpn
    name: staff vpn
    product: Example VPN
    version: "9.1"
    algorithm: RSA
    key_bits: 3072
    exposure: internet
    tags: [critical, long-lived-data]
  - name: misc signer
    algorithm: Ed25519
`
	assets, notes, err := Parse("systems.yaml", []byte(in))
	if err != nil || len(notes) != 0 || len(assets) != 2 {
		t.Fatalf("assets %d notes %v err %v", len(assets), notes, err)
	}
	if a := assets[0]; a.Algorithm != "RSA-3072" || a.Usage != asset.UsageKeyExchange || len(a.Tags) != 2 || a.Exposure != asset.ExposureInternet {
		t.Errorf("row 1 = %+v", a)
	}
	if a := assets[1]; a.Attributes["system_type"] != "other" || a.Algorithm != "Ed25519" {
		t.Errorf("row 2 = %+v", a)
	}
	// A bare list works too, and content sniffing handles unknown extensions.
	assets, _, err = Parse("upload", []byte("- name: x\n  algorithm: RSA-2048\n"))
	if err != nil || len(assets) != 1 {
		t.Errorf("bare list: %d, %v", len(assets), err)
	}
	assets, _, err = Parse("upload", []byte("name,algorithm\nx,RSA-2048\n"))
	if err != nil || len(assets) != 1 {
		t.Errorf("sniffed csv: %d, %v", len(assets), err)
	}
}

func TestWholeFileErrors(t *testing.T) {
	for name, in := range map[string]string{
		"a.csv":  "name,algorithm,colour\nx,RSA,red\n",
		"b.csv":  "wifi,office,RSA\n",
		"c.csv":  "",
		"d.yaml": "systems: {a: 1}\n",
		"e.yaml": "- name: x\n  colour: red\n",
		"f.yaml": "- name: [unterminated\n",
	} {
		if _, _, err := Parse(name, []byte(in)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestCertificateDerivesFactsAndPEMIsNotStored(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	ek, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rsaPEM := selfSigned(t, rk, &rk.PublicKey, "radius.example.com")
	ecPEM := selfSigned(t, ek, &ek.PublicKey, "ap.example.test")
	in := "system_type,name,algorithm,key_bits,certificate_pem\n" +
		"wifi,radius cert,,," + csvCell(rsaPEM) + "\n" +
		"appliance,ap cert,RSA,2048," + csvCell(ecPEM+rsaPEM) + "\n" +
		"wifi,garbage,,," + csvCell("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n") + "\n" +
		"wifi,not pem,,,hello\n"
	assets, notes, err := Parse("certs.csv", []byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 2 || len(notes) != 2 {
		t.Fatalf("assets %d, notes %v", len(assets), notes)
	}
	a := assets[0]
	spki, _ := x509.MarshalPKIXPublicKey(&rk.PublicKey)
	if a.Algorithm != "RSA-2048" || a.KeyBits != 2048 || a.Usage != asset.UsageCertificate || a.Fingerprint != asset.Fingerprint(spki) ||
		!strings.Contains(a.Attributes["subject"], "radius.example.com") || a.Attributes["not_after"] == "" {
		t.Errorf("rsa cert asset = %+v", a)
	}
	b := assets[1]
	if b.Algorithm != "ECDSA-P384" || b.KeyBits != 384 || b.Attributes["declared_algorithm"] != "RSA" || b.Attributes["chain_certificates_ignored"] != "1" {
		t.Errorf("ec cert asset = %+v", b)
	}
	out, _ := json.Marshal(map[string]any{"assets": assets, "notes": notes})
	for _, p := range []string{rsaPEM, ecPEM} {
		body := strings.Split(p, "\n")[1]
		if strings.Contains(string(out), body) || strings.Contains(string(out), "BEGIN CERTIFICATE") {
			t.Fatal("certificate PEM was stored in the result")
		}
	}
}

func TestPrivateKeyIsRejectedAndNeverEchoed(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	certPEM := selfSigned(t, key, &key.PublicKey, "leaky.example.test")
	lines := strings.Split(keyPEM, "\n")

	check := func(name string, assets []asset.CryptoAsset, notes []asset.Note, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(assets) != 0 {
			t.Errorf("%s: a row with a private key produced an asset", name)
		}
		if len(notes) != 1 || !strings.Contains(notes[0].Detail, "private key") {
			t.Errorf("%s: notes = %v", name, notes)
		}
		out, _ := json.Marshal(map[string]any{"assets": assets, "notes": notes})
		for _, l := range lines[1 : len(lines)-2] {
			if strings.Contains(string(out), l) {
				t.Fatalf("%s: private key bytes in the result", name)
			}
		}
	}
	// In the certificate column, next to a valid certificate.
	a, n, err := Parse("k.csv", []byte("name,certificate_pem\nleaky,"+csvCell(certPEM+keyPEM)+"\n"))
	check("certificate column", a, n, err)
	// In the wrong column (a shifted row).
	a, n, err = Parse("k.csv", []byte("name,algorithm,notes\nleaky,RSA-2048,"+csvCell(keyPEM)+"\n"))
	check("notes column", a, n, err)
	// YAML block scalar.
	y := "- name: leaky\n  algorithm: RSA-2048\n  location: |\n    " + strings.ReplaceAll(strings.TrimSpace(keyPEM), "\n", "\n    ") + "\n"
	a, n, err = Parse("k.yaml", []byte(y))
	check("yaml", a, n, err)

	// A file that is not valid CSV or YAML at all: the error must not quote it.
	_, _, err = Parse("k.csv", []byte("name,notes\nleaky,\""+keyPEM+"\n"))
	if err == nil || strings.Contains(err.Error(), lines[1]) {
		t.Errorf("csv error leaks or is nil: %v", err)
	}
	_, _, err = Parse("k.yaml", []byte("- name: [\n"+keyPEM))
	if err == nil || strings.Contains(err.Error(), lines[1]) {
		t.Errorf("yaml error leaks or is nil: %v", err)
	}
}

func TestConnectorRegisteredAndCollects(t *testing.T) {
	k, ok := connector.Lookup("import")
	if !ok {
		t.Fatal("import kind is not registered")
	}
	if g := k.Guide(); g.Kind != "import" || len(g.Fields) == 0 || len(g.Steps) == 0 {
		t.Errorf("guide = %+v", g)
	}
	if _, err := k.New(connector.Connection{Kind: "import"}, connector.Deps{}); err == nil {
		t.Error("New without a path should fail")
	}
	path := filepath.Join(t.TempDir(), "s.csv")
	os.WriteFile(path, []byte("name,algorithm\nx,RSA-2048\n"), 0o600)
	c, err := k.New(connector.Connection{Kind: "import", Config: map[string]string{"path": path}}, connector.Deps{})
	if err != nil {
		t.Fatal(err)
	}
	if p := c.Check(context.Background()); len(p) != 0 {
		t.Errorf("Check = %v", p)
	}
	res, err := c.Collect(context.Background())
	if err != nil || len(res.Assets) != 1 {
		t.Errorf("Collect = %+v, %v", res, err)
	}
	missing, _ := k.New(connector.Connection{Config: map[string]string{"path": path + ".gone"}}, connector.Deps{})
	if p := missing.Check(context.Background()); len(p) != 1 {
		t.Errorf("Check on a missing file = %v", p)
	}
	if _, err := missing.Collect(context.Background()); err == nil {
		t.Error("Collect on a missing file should fail")
	}
}
