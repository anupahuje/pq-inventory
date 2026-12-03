package repo

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"golang.org/x/crypto/ssh"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
	"github.com/mvdmanish4/pq-inventory/internal/fix"
	"github.com/mvdmanish4/pq-inventory/internal/policy"
)

func scanSample(t *testing.T) ([]asset.CryptoAsset, []asset.Note) {
	t.Helper()
	as, notes, err := Scan(context.Background(), "testdata/sample", Options{})
	if err != nil {
		t.Fatal(err)
	}
	return as, notes
}

func at(as []asset.CryptoAsset, loc, alg string) *asset.CryptoAsset {
	for i := range as {
		if as[i].Location == loc && as[i].Algorithm == alg {
			return &as[i]
		}
	}
	return nil
}

type want struct {
	loc   string
	alg   string
	usage asset.Usage
	bits  int
}

func check(t *testing.T, as []asset.CryptoAsset, cases []want) {
	t.Helper()
	for _, c := range cases {
		a := at(as, c.loc, c.alg)
		if a == nil {
			t.Errorf("missing %s %s", c.loc, c.alg)
			continue
		}
		if a.Usage != c.usage {
			t.Errorf("%s %s: usage %s, want %s", c.loc, c.alg, a.Usage, c.usage)
		}
		if c.bits != 0 && a.KeyBits != c.bits {
			t.Errorf("%s %s: bits %d, want %d", c.loc, c.alg, a.KeyBits, c.bits)
		}
		if a.Source != asset.SourceRepo || a.Exposure != asset.ExposureUnknown || a.ID == "" ||
			a.Location != fmt.Sprintf("%s:%d", a.Path, a.Line) {
			t.Errorf("%s: contract fields wrong: %+v", c.loc, a)
		}
	}
}

func TestPython(t *testing.T) {
	as, _ := scanSample(t)
	check(t, as, []want{
		{"py/keys.py:10", "RSA-2048", asset.UsageSignature, 2048}, // multi-line key_size
		{"py/keys.py:17", asset.ECDSAP256, asset.UsageSignature, 0},
		{"py/keys.py:21", asset.Ed25519, asset.UsageSignature, 0},
		{"py/keys.py:25", asset.X25519, asset.UsageKeyExchange, 0},
		{"py/keys.py:29", "RSA-2048", asset.UsageSignature, 2048},   // PyCryptodome
		{"py/keys.py:30", asset.ECDSAP384, asset.UsageSignature, 0}, // ECC.generate(curve='P-384')
		{"py/keys.py:35", "RSA-3072", asset.UsageSignature, 3072},   // paramiko
		{"py/keys.py:39", "RSA", asset.UsageKeyExchange, 0},         // OAEP
		{"py/tokens.py:5", "RSA", asset.UsageTokenSigning, 0},
		{"py/tokens.py:9", asset.ECDSAP256, asset.UsageTokenSigning, 0},
	})
	if a := at(as, "py/keys.py:10", "RSA-2048"); a != nil && a.Confidence != asset.ConfidenceMedium {
		t.Errorf("RSA of unknown purpose should be medium confidence, got %s", a.Confidence)
	}
	if a := at(as, "py/tokens.py:5", "RSA"); a != nil && a.Attributes["jwt_alg"] != "RS256" {
		t.Errorf("jwt_alg attribute missing: %v", a.Attributes)
	}
	for _, a := range as {
		if a.Path == "py/tokens.py" && a.Line == 14 {
			t.Errorf("HS256 must not be reported: %+v", a)
		}
	}
}

func TestJavaScriptAndTypeScript(t *testing.T) {
	as, _ := scanSample(t)
	check(t, as, []want{
		{"js/keys.js:3", asset.Secp256k1, asset.UsageSignature, 0},
		{"js/keys.js:4", "BLS12-381", asset.UsageSignature, 0},
		{"js/keys.js:7", "RSA-2048", asset.UsageSignature, 2048}, // modulusLength on the next line
		{"js/keys.js:14", asset.ECDSAP256, asset.UsageSignature, 0},
		{"js/keys.js:17", asset.ECDHSecp256k1, asset.UsageKeyExchange, 0},
		{"js/keys.js:19", asset.X25519, asset.UsageKeyExchange, 0},
		{"js/keys.js:19", asset.ECDHP256, asset.UsageKeyExchange, 0},
		{"js/keys.js:22", "RSA-4096", asset.UsageSignature, 4096},
		{"js/auth.js:4", asset.ECDSAP256, asset.UsageTokenSigning, 0},
		{"ts/webcrypto.ts:4", asset.ECDSAP256, asset.UsageSignature, 0},
		{"ts/webcrypto.ts:10", "RSA-3072", asset.UsageKeyExchange, 3072}, // RSA-OAEP
		{"ts/webcrypto.ts:21", asset.Ed25519, asset.UsageTokenSigning, 0},
	})
	for _, a := range as {
		if a.Path == "js/auth.js" && a.Line == 8 {
			t.Errorf("HS256 must not be reported: %+v", a)
		}
	}
}

func TestGo(t *testing.T) {
	as, _ := scanSample(t)
	check(t, as, []want{
		{"goapp/main.go:13", "BLS12-381", asset.UsageSignature, 0},
		{"goapp/main.go:20", "RSA-2048", asset.UsageSignature, 2048},
		{"goapp/main.go:21", asset.ECDSAP384, asset.UsageSignature, 0},
		{"goapp/main.go:22", asset.Ed25519, asset.UsageSignature, 0},
		{"goapp/main.go:23", asset.X25519, asset.UsageKeyExchange, 0},
		{"goapp/main.go:25", "unknown", asset.UsageCertificate, 0},
		{"goapp/main.go:30", asset.X25519MLKEM768, asset.UsageKeyExchange, 0},
		{"goapp/main.go:30", asset.ECDHP256, asset.UsageKeyExchange, 0},
		{"goapp/main.go:31", "TLS-1.2", asset.UsageProtocol, 0},
		{"goapp/main.go:36", "RSA", asset.UsageTokenSigning, 0},
		{"go.mod:3", asset.X25519, asset.UsageKeyExchange, 0},
	})
	if a := at(as, "go.mod:3", asset.X25519); a != nil && (a.Attributes["go_directive"] != "1.22" || a.Product != "go 1.22") {
		t.Errorf("go.mod asset: %+v", a)
	}
}

func TestKeyMaterialFiles(t *testing.T) {
	as, _ := scanSample(t)
	check(t, as, []want{
		{"keys/service.pub.pem:1", "RSA-3072", asset.UsageSignature, 3072},
		{"certs/api.example.test.crt:1", asset.ECDSAP256, asset.UsageCertificate, 256},
		{"ssh/authorized_keys:2", asset.Ed25519, asset.UsageSignature, 0},
		{"keys/jwks.json:4", asset.ECDSAP256, asset.UsageTokenSigning, 0},
	})

	data, _ := os.ReadFile("testdata/sample/keys/service.pub.pem")
	blk, _ := pem.Decode(data)
	if a := at(as, "keys/service.pub.pem:1", "RSA-3072"); a != nil && a.Fingerprint != asset.Fingerprint(blk.Bytes) {
		t.Errorf("public key fingerprint %q, want SPKI fingerprint", a.Fingerprint)
	}
	data, _ = os.ReadFile("testdata/sample/ssh/authorized_keys")
	k, _, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		t.Fatal(err)
	}
	if a := at(as, "ssh/authorized_keys:2", asset.Ed25519); a != nil && a.Fingerprint != ssh.FingerprintSHA256(k) {
		t.Errorf("ssh fingerprint %q", a.Fingerprint)
	}
	if a := at(as, "certs/api.example.test.crt:1", asset.ECDSAP256); a != nil && a.Attributes["in_test_path"] != "" {
		t.Errorf("a .test domain in a file name is not a test path: %v", a.Attributes)
	}
	for _, a := range as {
		if a.Path == "docs/keys.md" {
			t.Errorf("a private key header in documentation is not a key: %+v", a)
		}
		if a.Attributes["private_key_in_repo"] != "" {
			t.Errorf("sample has no private keys, got %+v", a)
		}
	}
}

func TestNotes(t *testing.T) {
	_, notes := scanSample(t)
	var node, py bool
	for _, n := range notes {
		node = node || (n.Target == "package.json" && strings.Contains(n.Detail, ">=20"))
		py = py || (n.Target == "requirements.txt" && strings.Contains(n.Detail, "==42.0.5"))
	}
	if !node || !py {
		t.Errorf("runtime notes missing: %+v", notes)
	}
}

func TestGoModVersions(t *testing.T) {
	cases := []struct {
		gomod string
		want  bool
		attr  string
	}{
		{"module example.com/a\n\ngo 1.23\n", true, "go_directive"},
		{"module example.com/a\n\ngo 1.24\n", false, ""},
		{"module example.com/a\n\ngo 1.27.1\n", false, ""},
		{"module example.com/a\n\ngo 1.22\n\ngodebug tlsmlkem=1\n", false, ""},
		{"module example.com/a\n\ngo 1.25\n\ngodebug (\n\ttlsmlkem=0\n)\n", true, "godebug"},
	}
	for _, c := range cases {
		dir := t.TempDir()
		write(t, dir, "go.mod", c.gomod)
		as, _, err := Scan(context.Background(), dir, Options{})
		if err != nil {
			t.Fatal(err)
		}
		if got := len(as) == 1; got != c.want {
			t.Errorf("%q: got %d assets, want finding=%v", c.gomod, len(as), c.want)
			continue
		}
		if c.want && as[0].Attributes[c.attr] == "" {
			t.Errorf("%q: attribute %s missing: %v", c.gomod, c.attr, as[0].Attributes)
		}
	}
}

func TestTestPathsGetLowConfidence(t *testing.T) {
	dir := t.TempDir()
	code := "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
	write(t, dir, "app/keys.py", code)
	write(t, dir, "tests/test_keys.py", code)
	write(t, dir, "app/fixtures/keys.py", code)
	write(t, dir, "app/keys_test.py", code)
	as, _, err := Scan(context.Background(), dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(as) != 4 {
		t.Fatalf("want 4 assets, got %d", len(as))
	}
	for _, a := range as {
		inTest := a.Path != "app/keys.py"
		if inTest != (a.Attributes["in_test_path"] == "true") || inTest != (a.Confidence == asset.ConfidenceLow) {
			t.Errorf("%s: confidence %s, attrs %v", a.Path, a.Confidence, a.Attributes)
		}
	}
}

func TestExclusions(t *testing.T) {
	dir := t.TempDir()
	code := "import \"crypto/rsa\"\nvar k, _ = rsa.GenerateKey(nil, 2048)\n"
	write(t, dir, "src/main.go", code)
	write(t, dir, "vendor/example.com/lib/lib.go", code)
	write(t, dir, "web/node_modules/pkg/index.js", "crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })\n")
	write(t, dir, "pkg/a/testdata/x.go", code)
	write(t, dir, "testdata/y.go", code)
	write(t, dir, "dist/app.min.js", "crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })\n")
	write(t, dir, ".git/hooks/z.go", code)
	as, _, err := Scan(context.Background(), dir, Options{Exclude: []string{
		"**/testdata/**", "vendor/**", "**/node_modules/**", "*.min.js",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(as) != 1 || as[0].Path != "src/main.go" {
		t.Fatalf("want only src/main.go, got %+v", as)
	}

	ex := newExcluder([]string{"**/testdata/**", "vendor/**", "docs/*.md", "*.min.js"})
	for p, want := range map[string]bool{
		"testdata/a.go": true, "x/y/testdata/a.go": true, "testdatax/a.go": false,
		"vendor/a/b.go": true, "src/vendor/a.go": false, "docs/a.md": true, "docs/x/a.md": false,
		"a/b.min.js": true, "a/b.js": false,
	} {
		if got := ex.file(p); got != want {
			t.Errorf("exclude file %q = %v, want %v", p, got, want)
		}
	}
	if !ex.dir("vendor") || !ex.dir("a/testdata") || ex.dir("src") {
		t.Error("directory exclusion wrong")
	}
}

func TestSkipsBinaryLargeAndSymlinks(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	code := "crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })\n"
	write(t, dir, "bin.js", "\x00\x01"+code)
	write(t, dir, "big.js", code+strings.Repeat("// padding\n", MaxFileSize/10))
	write(t, outside, "secret.js", code)
	if err := os.Symlink(filepath.Join(outside, "secret.js"), filepath.Join(dir, "link.js")); err != nil {
		t.Skip("symlinks not supported:", err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "linkdir")); err != nil {
		t.Fatal(err)
	}
	as, notes, err := Scan(context.Background(), dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(as) != 0 {
		t.Fatalf("binary, large and symlinked files must be skipped, got %+v", as)
	}
	var large bool
	for _, n := range notes {
		large = large || strings.Contains(n.Detail, "big.js")
	}
	if !large {
		t.Errorf("large file note missing: %+v", notes)
	}
}

func TestContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := Scan(ctx, "testdata/sample", Options{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
}

func TestOneAssetPerLine(t *testing.T) {
	dir := t.TempDir()
	// Two rules match (paramiko class reference and RSAKey.generate): one asset.
	write(t, dir, "k.py", "import paramiko\nk = paramiko.RSAKey.generate(bits=3072)\n")
	as, _, err := Scan(context.Background(), dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(as) != 1 || as[0].Algorithm != "RSA-3072" {
		t.Fatalf("want one RSA-3072 asset, got %+v", as)
	}
}

// privateKeyTree writes private keys of every supported format into a temp
// directory. They are generated at test time and never committed.
type privFixture struct {
	dir     string
	secrets []string // substrings that must never appear in output
	spki    map[string]string
}

func privateKeyTree(t *testing.T) privFixture {
	t.Helper()
	f := privFixture{dir: t.TempDir(), spki: map[string]string{}}
	add := func(rel string, blk *pem.Block, pub any) string {
		text := string(pem.EncodeToMemory(blk))
		write(t, f.dir, rel, text)
		f.addSecret(blk.Bytes, text)
		if pub != nil {
			der, err := x509.MarshalPKIXPublicKey(pub)
			if err != nil {
				t.Fatal(err)
			}
			f.spki[rel] = asset.Fingerprint(der)
		}
		return text
	}

	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaPEM := add("keys/server.pem", &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rk)}, &rk.PublicKey)

	ek, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	ecDER, _ := x509.MarshalECPrivateKey(ek)
	add("keys/ec.key", &pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER}, &ek.PublicKey)

	epub, epriv, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(epriv)
	add("keys/ed.pem", &pem.Block{Type: "PRIVATE KEY", Bytes: der}, epub)

	spub, spriv, _ := ed25519.GenerateKey(rand.Reader)
	blk, err := ssh.MarshalPrivateKey(spriv, "deploy@example.test")
	if err != nil {
		t.Fatal(err)
	}
	add(".ssh/id_ed25519", blk, nil)
	sk, _ := ssh.NewPublicKey(spub)
	f.spki[".ssh/id_ed25519"] = ssh.FingerprintSHA256(sk)

	blk, err = ssh.MarshalPrivateKeyWithPassphrase(rk, "", []byte("example-passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	add(".ssh/id_rsa_enc", blk, nil)

	add("keys/enc.p8", &pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rk)}, nil)

	// The same RSA key embedded in source as an escaped string.
	escaped := strings.ReplaceAll(strings.TrimSpace(rsaPEM), "\n", `\n`)
	write(t, f.dir, "src/config.js", "const crypto = require('crypto');\n\nconst KEY = \""+escaped+"\";\nmodule.exports = KEY;\n")

	// The EC key as concatenated string literals, one PEM line per literal.
	var py strings.Builder
	py.WriteString("KEY = (\n")
	for _, l := range strings.Split(strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER}))), "\n") {
		py.WriteString("    \"" + l + "\\n\"\n")
	}
	py.WriteString(")\n")
	write(t, f.dir, "app/settings.py", py.String())

	// A private JWK.
	jwk := map[string]string{
		"kty": "RSA", "kid": "k1", "alg": "RS256",
		"n": base64.RawURLEncoding.EncodeToString(rk.N.Bytes()),
		"e": "AQAB",
		"d": base64.RawURLEncoding.EncodeToString(rk.D.Bytes()),
		"p": base64.RawURLEncoding.EncodeToString(rk.Primes[0].Bytes()),
		"q": base64.RawURLEncoding.EncodeToString(rk.Primes[1].Bytes()),
	}
	jb, _ := json.MarshalIndent(jwk, "", "  ")
	write(t, f.dir, "keys/signing.jwk", string(jb))
	for _, m := range []string{"d", "p", "q"} {
		f.secrets = append(f.secrets, windows(jwk[m], 16)...)
	}
	return f
}

func (f *privFixture) addSecret(der []byte, text string) {
	for _, l := range strings.Split(text, "\n") {
		if l != "" && !strings.HasPrefix(l, "-----") && !strings.Contains(l, ":") {
			f.secrets = append(f.secrets, l)
		}
	}
	f.secrets = append(f.secrets, windows(base64.StdEncoding.EncodeToString(der), 20)...)
	f.secrets = append(f.secrets, windows(base64.RawURLEncoding.EncodeToString(der), 20)...)
}

// windows returns overlapping substrings of length n.
func windows(s string, n int) []string {
	var out []string
	for i := 0; i+n <= len(s); i += n / 2 {
		out = append(out, s[i:i+n])
	}
	return out
}

func TestPrivateKeys(t *testing.T) {
	f := privateKeyTree(t)
	as, notes, err := Scan(context.Background(), f.dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		loc, alg string
		bits     int
		enc      bool
	}{
		{"keys/server.pem:1", "RSA-2048", 2048, false},
		{"keys/ec.key:1", asset.ECDSAP384, 384, false},
		{"keys/ed.pem:1", asset.Ed25519, 256, false},
		{".ssh/id_ed25519:1", asset.Ed25519, 256, false},
		{".ssh/id_rsa_enc:1", "RSA-2048", 2048, true},
		{"keys/enc.p8:1", "unknown", 0, true},
		{"src/config.js:3", "RSA-2048", 2048, false},
		{"app/settings.py:2", asset.ECDSAP384, 384, false},
		{"keys/signing.jwk:6", "RSA-2048", 2048, false},
	}
	for _, c := range cases {
		a := at(as, c.loc, c.alg)
		if a == nil {
			t.Errorf("missing private key %s %s", c.loc, c.alg)
			continue
		}
		if a.Attributes["private_key_in_repo"] != "true" || a.Confidence != asset.ConfidenceHigh || a.KeyBits != c.bits {
			t.Errorf("%s: %+v", c.loc, a)
		}
		if (a.Attributes["encrypted"] == "true") != c.enc {
			t.Errorf("%s: encrypted=%q, want %v", c.loc, a.Attributes["encrypted"], c.enc)
		}
	}
	for rel, fp := range f.spki {
		var got string
		for _, a := range as {
			if a.Path == rel {
				got = a.Fingerprint
			}
		}
		if got != fp {
			t.Errorf("%s: fingerprint %q, want public fingerprint %q", rel, got, fp)
		}
	}
	if a := at(as, "keys/server.pem:1", "RSA-2048"); a != nil &&
		a.Evidence.Observed != "Private key file (RSA-2048) committed at keys/server.pem:1" {
		t.Errorf("evidence %q", a.Evidence.Observed)
	}

	out, err := json.Marshal(struct {
		A []asset.CryptoAsset
		N []asset.Note
	}{as, notes})
	if err != nil {
		t.Fatal(err)
	}
	if len(f.secrets) < 100 {
		t.Fatalf("test is too weak: only %d secret substrings", len(f.secrets))
	}
	for _, s := range f.secrets {
		if strings.Contains(string(out), s) {
			t.Fatalf("output contains private key material %q", s)
		}
	}
	if strings.Contains(string(out), "PRIVATE KEY-----") {
		t.Fatal("output contains PEM text")
	}
}

func TestRepoFindingsGetRepoRecipes(t *testing.T) {
	sample, _ := scanSample(t)
	f := privateKeyTree(t)
	priv, _, err := Scan(context.Background(), f.dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	book, err := fix.Load()
	if err != nil {
		t.Fatal(err)
	}
	prof, err := policy.Load("interim-2026-12")
	if err != nil {
		t.Fatal(err)
	}
	expect := map[string]string{
		"keys/server.pem:1":            "repo-private-key",
		"keys/enc.p8:1":                "repo-private-key",
		"keys/signing.jwk:6":           "repo-private-key",
		"go.mod:3":                     "repo-go-directive",
		"goapp/main.go:13":             "repo-pairing",
		"js/keys.js:4":                 "repo-pairing",
		"py/tokens.py:5":               "repo-jwt-alg",
		"goapp/main.go:31":             "repo-tls-maxversion",
		"keys/service.pub.pem:1":       "repo-stopgap",
		"certs/api.example.test.crt:1": "repo-key-material",
		"ssh/authorized_keys:2":        "repo-key-material",
		"py/keys.py:25":                "repo-kex-code",
		"py/keys.py:10":                "repo-signature-code",
		"ts/webcrypto.ts:10":           "repo-stopgap",
		"goapp/main.go:25":             "repo-signature-code",
		"js/keys.js:17":                "repo-kex-code",
	}
	seen := map[string]bool{}
	for _, a := range append(sample, priv...) {
		fd := policy.Finding{Asset: a, Classification: prof.Classify(a)}
		fx := book.For(fd)
		// pq-ready gets external.yaml's source-independent no-action, and
		// legacy (classically broken) gets generic-legacy.
		if !strings.HasPrefix(fx.RecipeID, "repo-") && fx.RecipeID != "no-action" &&
			!(fx.RecipeID == "generic-legacy" && fd.Classification.Status == policy.StatusLegacy) {
			t.Errorf("%s %s (%s): got recipe %s, want a repo recipe", a.Location, a.Algorithm, fd.Classification.Status, fx.RecipeID)
		}
		if fx.RecipeID == "no-action" && fd.Classification.Status != policy.StatusPQReady {
			t.Errorf("%s: no-action for status %s", a.Location, fd.Classification.Status)
		}
		if want, ok := expect[a.Location]; ok {
			seen[a.Location] = true
			if fx.RecipeID != want {
				t.Errorf("%s %s: recipe %s, want %s", a.Location, a.Algorithm, fx.RecipeID, want)
			}
		}
		for _, s := range append(fx.Steps, fx.Title) {
			if strings.Contains(s, "{") {
				t.Errorf("%s: unfilled placeholder in %q", fx.RecipeID, s)
			}
		}
	}
	for loc := range expect {
		if !seen[loc] {
			t.Errorf("no asset at %s", loc)
		}
	}
	// The TLS group list: P-256 gets the TLS recipe, the hybrid needs nothing.
	for _, a := range sample {
		if a.Location != "goapp/main.go:30" {
			continue
		}
		fx := book.For(policy.Finding{Asset: a, Classification: prof.Classify(a)})
		want := map[string]string{asset.ECDHP256: "repo-tls-groups", asset.X25519MLKEM768: "no-action"}[a.Algorithm]
		if fx.RecipeID != want {
			t.Errorf("%s: recipe %s, want %s", a.Algorithm, fx.RecipeID, want)
		}
	}
}

func write(t *testing.T, dir, rel, content string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestPairingImportsOnly(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.go", "package a\n\nimport (\n\t\"github.com/consensys/gnark-crypto/ecc/bn254\"\n)\n\nvar names = []string{\"bls12381\", \"bn254\"}\n")
	as, _, err := Scan(context.Background(), dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(as) != 1 || as[0].Algorithm != "BN254" || as[0].Line != 4 {
		t.Fatalf("want one BN254 import at line 4, got %+v", as)
	}
}

func TestGoogleServiceAccountAssertion(t *testing.T) {
	dir := t.TempDir()
	src := `const header = base64url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
const res = await fetch("https://oauth2.googleapis.com/token", { method: "POST" });
`
	if err := os.WriteFile(filepath.Join(dir, "sa.ts"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	as, _, err := Scan(context.Background(), dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, a := range as {
		if a.Usage == asset.UsageTokenSigning {
			found = true
			if a.Attributes["jwt_audience"] != "google-oauth" {
				t.Errorf("jwt_audience not set: %v", a.Attributes)
			}
		}
	}
	if !found {
		t.Fatal("RS256 assertion not reported")
	}
}

// ScanFS on an in-memory tree: locations carry the repository prefix, paths
// stay repository-relative, and the attribute repo is set.
func TestScanFS(t *testing.T) {
	tree := fstest.MapFS{
		"go.mod":                 {Data: []byte("module example.com/app\n\ngo 1.22\n")},
		"cmd/server/main.go":     {Data: []byte("package main\n\nimport \"crypto/rsa\"\n\nvar _, _ = rsa.GenerateKey(nil, 2048)\n")},
		"node_modules/x/main.go": {Data: []byte("package x\n\nimport \"crypto/rsa\"\n\nvar _, _ = rsa.GenerateKey(nil, 1024)\n")},
		"package.json":           {Data: []byte(`{"engines":{"node":">=18"}}`)},
		"big.txt":                {Data: []byte(strings.Repeat("a", MaxFileSize+1))},
	}
	as, notes, err := ScanFS(context.Background(), tree, "/example-org/app/", Options{Exclude: DefaultExcludes})
	if err != nil {
		t.Fatal(err)
	}
	a := at(as, "example-org/app/cmd/server/main.go:5", "RSA-2048")
	if a == nil {
		t.Fatalf("missing prefixed asset; got %+v", as)
	}
	if a.Path != "cmd/server/main.go" || a.Line != 5 || a.Attributes["repo"] != "example-org/app" || a.Source != asset.SourceRepo ||
		a.ID != asset.MakeID(asset.SourceRepo, a.Location, a.Usage, a.Algorithm) {
		t.Errorf("asset: %+v", a)
	}
	if g := at(as, "example-org/app/go.mod:3", asset.X25519); g == nil || g.Path != "go.mod" {
		t.Errorf("go.mod asset: %+v", g)
	}
	for _, x := range as {
		if strings.Contains(x.Location, "node_modules") {
			t.Errorf("excluded directory scanned: %s", x.Location)
		}
	}
	var sawRuntime, sawLarge bool
	for _, n := range notes {
		if n.Target == "example-org/app/package.json" && n.Probe == "repo-runtime" {
			sawRuntime = true
		}
		if n.Target == "example-org/app" && strings.Contains(n.Detail, "big.txt") {
			sawLarge = true
		}
	}
	if !sawRuntime || !sawLarge {
		t.Errorf("notes: %+v", notes)
	}
}

// With no prefix, ScanFS over a directory gives exactly what Scan gives.
func TestScanFSMatchesScan(t *testing.T) {
	want, wantNotes := scanSample(t)
	got, gotNotes, err := ScanFS(context.Background(), os.DirFS("testdata/sample"), "", Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) || len(got) == 0 {
		t.Fatalf("ScanFS found %d assets, Scan %d", len(got), len(want))
	}
	for i := range want {
		if got[i].ID != want[i].ID || got[i].Location != want[i].Location || got[i].Path != want[i].Path ||
			got[i].Algorithm != want[i].Algorithm || got[i].Attributes["repo"] != "" {
			t.Errorf("asset %d differs: %+v vs %+v", i, got[i], want[i])
		}
	}
	if len(gotNotes) != len(wantNotes) {
		t.Errorf("notes: %d vs %d", len(gotNotes), len(wantNotes))
	}
}

func TestPathFilter(t *testing.T) {
	skip := PathFilter(DefaultExcludes)
	for p, want := range map[string]bool{
		"main.go":                       false,
		"src/vendorized/x.go":           false,
		"node_modules/x/index.js":       true,
		"web/node_modules/x/index.js":   true,
		"vendor/example.com/x/x.go":     true,
		"dist/app.js":                   true,
		"static/app.min.js":             true,
		".git/config":                   true,
		".github/workflows/release.yml": false,
	} {
		if got := skip(p); got != want {
			t.Errorf("skip(%q) = %v, want %v", p, got, want)
		}
	}
}
