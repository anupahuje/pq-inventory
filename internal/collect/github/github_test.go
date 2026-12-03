package github

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
	"github.com/mvdmanish4/pq-inventory/internal/fix"
	"github.com/mvdmanish4/pq-inventory/internal/policy"
)

const testToken = "ghp_TESTTOKENexample0000000000000000000000"

func authorizedKey(t *testing.T, pub any) string {
	t.Helper()
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

type testKeys struct {
	ed, rsa2048, p256, signing string
}

func newTestKeys(t *testing.T) testKeys {
	t.Helper()
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ek, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sigPub, _, _ := ed25519.GenerateKey(rand.Reader)
	return testKeys{
		ed:      authorizedKey(t, edPub),
		rsa2048: authorizedKey(t, &rk.PublicKey),
		p256:    authorizedKey(t, &ek.PublicKey),
		signing: authorizedKey(t, sigPub),
	}
}

// OpenPGP packet builders (RFC 9580 section 5.5.2), test only.
func mpi(b []byte) []byte {
	n := new(big.Int).SetBytes(b)
	out := binary.BigEndian.AppendUint16(nil, uint16(n.BitLen()))
	return append(out, n.Bytes()...)
}

func pgpPacket(tag byte, body []byte) []byte {
	out := []byte{0xC0 | tag}
	switch l := len(body); {
	case l < 192:
		out = append(out, byte(l))
	case l < 8384:
		l -= 192
		out = append(out, byte(l>>8)+192, byte(l))
	default:
		out = append(out, 255)
		out = binary.BigEndian.AppendUint32(out, uint32(l))
	}
	return append(out, body...)
}

func pgpRSA(t *testing.T, bits int, tag byte) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte{4, 0x65, 0, 0, 0, 1}
	body = append(body, mpi(k.N.Bytes())...)
	body = append(body, mpi(big.NewInt(int64(k.E)).Bytes())...)
	return base64.StdEncoding.EncodeToString(pgpPacket(tag, body))
}

func pgpEd25519(tag byte) string {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	oid := []byte{0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01}
	body := []byte{4, 0x65, 0, 0, 0, 22, byte(len(oid))}
	body = append(body, oid...)
	body = append(body, mpi(append([]byte{0x40}, pub...))...)
	return base64.StdEncoding.EncodeToString(pgpPacket(tag, body))
}

func b64(s string) string {
	// The contents API wraps base64 at 60 columns; mimic that.
	enc := base64.StdEncoding.EncodeToString([]byte(s))
	var sb strings.Builder
	for len(enc) > 60 {
		sb.WriteString(enc[:60] + "\n")
		enc = enc[60:]
	}
	sb.WriteString(enc)
	return sb.String()
}

const releaseYML = `name: release
on: push
jobs:
  sign:
    runs-on: ubuntu-latest
    steps:
      - uses: sigstore/cosign-installer@v3
      # cosign sign --key commented-out.key should be ignored
      - run: cosign sign --yes ghcr.io/example-org/app@${DIGEST}
      - run: |
          cosign sign-blob \
            --key env://COSIGN_PRIVATE_KEY \
            --output-signature app.sig app.tar.gz
      - run: minisign -S -s minisign.key -m app.tar.gz
`

const ciYAML = `name: ci
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: crazy-max/ghaction-import-gpg@v6
        with:
          gpg_private_key: ${{ secrets.GPG_PRIVATE_KEY }}
      - run: gpg --batch --passphrase hunter2secret --detach-sign --armor dist/app.tar.gz
      - run: gpg --verify dist/app.tar.gz.asc
`

type fakeGitHub struct {
	t        *testing.T
	srv      *httptest.Server
	mu       sync.Mutex
	requests []string
	routes   map[string]http.HandlerFunc
}

func newFake(t *testing.T) *fakeGitHub {
	f := &fakeGitHub{t: t, routes: map[string]http.HandlerFunc{}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.requests = append(f.requests, r.Method+" "+r.URL.RequestURI())
		f.mu.Unlock()
		if r.Method != http.MethodGet {
			t.Errorf("non-GET request: %s %s", r.Method, r.URL)
			http.Error(w, "read-only", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("User-Agent") != "pq-inventory" {
			t.Errorf("User-Agent = %q", r.Header.Get("User-Agent"))
		}
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			http.Error(w, `{"message":"Bad credentials"}`, http.StatusUnauthorized)
			return
		}
		key := r.URL.Path
		if p := r.URL.Query().Get("page"); p != "" {
			key += "?page=" + p
		}
		h, ok := f.routes[key]
		if !ok {
			http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
			return
		}
		w.Header().Set("X-RateLimit-Remaining", "4999")
		h(w, r)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeGitHub) json(path string, v any) {
	f.routes[path] = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
}

func (f *fakeGitHub) status(path string, code int, hdr map[string]string) {
	f.routes[path] = func(w http.ResponseWriter, r *http.Request) {
		for k, v := range hdr {
			w.Header().Set(k, v)
		}
		w.WriteHeader(code)
		// Echo the token in the body to make sure bodies never reach notes.
		fmt.Fprintf(w, `{"message":"denied for %s"}`, r.Header.Get("Authorization"))
	}
}

func repoJSON(name string, archived bool) map[string]any {
	return map[string]any{"name": name, "full_name": "example-org/" + name, "archived": archived,
		"owner": map[string]any{"login": "example-org"}}
}

// standardOrg sets up an organization with three repos over two pages.
func standardOrg(t *testing.T) (*fakeGitHub, testKeys) {
	f := newFake(t)
	k := newTestKeys(t)
	f.json("/orgs/example-org", map[string]any{"login": "example-org"})
	f.routes["/orgs/example-org/repos"] = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("per_page") == "" {
			t.Errorf("per_page = %q", r.URL.Query().Get("per_page"))
		}
		w.Header().Set("Link", fmt.Sprintf(`<%s/orgs/example-org/repos?per_page=100&page=2>; rel="next", <%s/orgs/example-org/repos?per_page=100&page=2>; rel="last"`, f.srv.URL, f.srv.URL))
		_ = json.NewEncoder(w).Encode([]any{repoJSON("app", false), repoJSON("lib", false)})
	}
	f.json("/orgs/example-org/repos?page=2", []any{repoJSON("old", true)})

	last := "2026-11-01T00:00:00Z"
	f.json("/repos/example-org/app/keys", []any{
		map[string]any{"id": 1, "key": k.ed, "title": "ci deploy", "read_only": true, "created_at": "2025-01-01T00:00:00Z", "last_used": last},
		map[string]any{"id": 2, "key": k.rsa2048, "title": "legacy push", "read_only": false, "created_at": "2020-01-01T00:00:00Z"},
		map[string]any{"id": 3, "key": k.p256, "title": "mirror", "read_only": true, "created_at": "2024-01-01T00:00:00Z"},
	})
	f.status("/repos/example-org/lib/keys", http.StatusForbidden, nil)
	f.json("/repos/example-org/old/keys", []any{
		map[string]any{"id": 9, "key": k.ed, "title": "archived key", "read_only": true},
	})

	f.json("/repos/example-org/app/contents/.github/workflows", []any{
		map[string]any{"name": "release.yml", "path": ".github/workflows/release.yml", "type": "file"},
		map[string]any{"name": "ci.yaml", "path": ".github/workflows/ci.yaml", "type": "file"},
		map[string]any{"name": "README.md", "path": ".github/workflows/README.md", "type": "file"},
	})
	f.json("/repos/example-org/app/contents/.github/workflows/release.yml", map[string]any{"encoding": "base64", "content": b64(releaseYML)})
	f.json("/repos/example-org/app/contents/.github/workflows/ci.yaml", map[string]any{"encoding": "base64", "content": b64(ciYAML)})

	f.json("/orgs/example-org/members", []any{map[string]any{"login": "dev-one"}})
	f.json("/users/dev-one/ssh_signing_keys", []any{map[string]any{"id": 77, "key": k.signing, "title": "laptop", "created_at": "2025-05-05T00:00:00Z"}})
	f.json("/users/dev-one/gpg_keys", []any{map[string]any{
		"id": 5, "key_id": "AAAABBBBCCCCDDDD", "public_key": pgpRSA(t, 2048, 6), "can_sign": true, "can_certify": true,
		"emails": []any{map[string]any{"email": "dev-one@example.test", "verified": true}},
		"subkeys": []any{
			map[string]any{"id": 6, "key_id": "1111222233334444", "public_key": pgpEd25519(14), "can_sign": true},
			map[string]any{"id": 7, "key_id": "5555666677778888", "public_key": pgpRSA(t, 1024, 14), "can_sign": false},
		},
	}})
	return f, k
}

func byLocation(as []asset.CryptoAsset) map[string]asset.CryptoAsset {
	m := map[string]asset.CryptoAsset{}
	for _, a := range as {
		m[a.Location] = a
	}
	return m
}

func TestScan(t *testing.T) {
	f, k := standardOrg(t)
	assets, notes, err := Scan(context.Background(), Options{Org: "example-org", Token: testToken, BaseURL: f.srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	got := byLocation(assets)
	for _, a := range assets {
		t.Logf("%s %s %s %s %v", a.Location, a.Usage, a.Algorithm, a.Confidence, a.Attributes)
		if a.Source != asset.SourceGitHub || a.ID == "" {
			t.Errorf("%s: source %q id %q", a.Location, a.Source, a.ID)
		}
	}

	// Deploy keys by algorithm (acceptance item 7).
	edKey, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(k.ed))
	want := map[string]string{
		"github:example-org/app/deploy-keys/1": asset.Ed25519,
		"github:example-org/app/deploy-keys/2": "RSA-2048",
		"github:example-org/app/deploy-keys/3": asset.ECDSAP256,
		"github:example-org/old/deploy-keys/9": asset.Ed25519,
	}
	for loc, alg := range want {
		a, ok := got[loc]
		if !ok {
			t.Errorf("missing deploy key %s", loc)
			continue
		}
		if a.Algorithm != alg || a.Usage != asset.UsageSignature || a.Exposure != asset.ExposureInternet ||
			a.Attributes["purpose"] != "deploy-key" || a.Fingerprint == "" {
			t.Errorf("%s: %+v", loc, a)
		}
	}
	d1 := got["github:example-org/app/deploy-keys/1"]
	if d1.Fingerprint != ssh.FingerprintSHA256(edKey) || d1.Attributes["read_only"] != "true" ||
		d1.Attributes["last_used"] != "2026-11-01T00:00:00Z" || d1.Attributes["title"] != "ci deploy" || d1.Attributes["repo"] != "example-org/app" {
		t.Errorf("deploy key 1 attributes: %+v", d1)
	}
	if got["github:example-org/app/deploy-keys/2"].KeyBits != 2048 {
		t.Errorf("rsa bits: %+v", got["github:example-org/app/deploy-keys/2"])
	}
	if got["github:example-org/old/deploy-keys/9"].Attributes["archived"] != "true" {
		t.Error("archived repo not tagged")
	}

	// 403 on /keys -> note, not failure.
	found := false
	for _, n := range notes {
		if n.Target == "github:example-org/lib" && n.Probe == "deploy-keys" && strings.Contains(n.Detail, "admin") {
			found = true
		}
	}
	if !found {
		t.Errorf("no deploy-keys note for lib: %+v", notes)
	}

	// Workflows.
	wf := map[string]struct{ alg, tool, mode string }{
		"github:example-org/app/.github/workflows/release.yml:9":  {asset.ECDSAP256, "cosign", "keyless"},
		"github:example-org/app/.github/workflows/release.yml:11": {asset.ECDSAP256, "cosign", "key"},
		"github:example-org/app/.github/workflows/release.yml:14": {asset.Ed25519, "minisign", "key"},
		"github:example-org/app/.github/workflows/ci.yaml:7":      {"RSA", "gpg", "key"},
		"github:example-org/app/.github/workflows/ci.yaml:10":     {"RSA", "gpg", "key"},
	}
	for loc, w := range wf {
		a, ok := got[loc]
		if !ok {
			t.Errorf("missing workflow asset %s", loc)
			continue
		}
		if a.Algorithm != w.alg || a.Attributes["tool"] != w.tool || a.Attributes["mode"] != w.mode || a.Usage != asset.UsageCodeSigning || a.Path == "" || a.Line == 0 {
			t.Errorf("%s: %+v", loc, a)
		}
	}
	if a := got["github:example-org/app/.github/workflows/release.yml:9"]; a.Confidence != asset.ConfidenceMedium {
		t.Errorf("keyless confidence %s", a.Confidence)
	}
	if a := got["github:example-org/app/.github/workflows/release.yml:11"]; a.Confidence != asset.ConfidenceLow || a.Attributes["key_ref"] != "env" {
		t.Errorf("keyed cosign: %+v", a)
	}
	for loc := range got {
		if strings.HasSuffix(loc, "release.yml:7") || strings.HasSuffix(loc, "release.yml:8") || strings.HasSuffix(loc, "ci.yaml:11") {
			t.Errorf("unexpected asset (installer with sign command, comment, or gpg --verify): %s", loc)
		}
	}

	// Signing keys.
	if a := got["github:user/dev-one/ssh-signing/77"]; a.Algorithm != asset.Ed25519 || a.Usage != asset.UsageCodeSigning {
		t.Errorf("ssh signing key: %+v", a)
	}
	if a := got["github:user/dev-one/gpg/AAAABBBBCCCCDDDD"]; a.Algorithm != "RSA-2048" || a.KeyBits != 2048 {
		t.Errorf("gpg primary: %+v", a)
	}
	if a := got["github:user/dev-one/gpg/AAAABBBBCCCCDDDD/subkey/1111222233334444"]; a.Algorithm != asset.Ed25519 {
		t.Errorf("gpg signing subkey: %+v", a)
	}
	if _, ok := got["github:user/dev-one/gpg/AAAABBBBCCCCDDDD/subkey/5555666677778888"]; ok {
		t.Error("encryption-only subkey should not be emitted")
	}

	// No secrets or emails anywhere.
	out, _ := json.Marshal(struct {
		A []asset.CryptoAsset
		N []asset.Note
	}{assets, notes})
	for _, bad := range []string{testToken, "dev-one@example.test", "hunter2secret"} {
		if strings.Contains(string(out), bad) {
			t.Errorf("output contains %q", bad)
		}
	}
	// Pagination was followed.
	f.mu.Lock()
	defer f.mu.Unlock()
	if !strings.Contains(strings.Join(f.requests, "\n"), "page=2") {
		t.Error("second page of repos not requested")
	}
}

func TestScanMaxRepos(t *testing.T) {
	f, _ := standardOrg(t)
	assets, notes, err := Scan(context.Background(), Options{Org: "example-org", Token: testToken, BaseURL: f.srv.URL, MaxRepos: 1})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range assets {
		if strings.Contains(a.Location, "/lib/") || strings.Contains(a.Location, "/old/") {
			t.Errorf("repo beyond MaxRepos scanned: %s", a.Location)
		}
	}
	found := false
	for _, n := range notes {
		if n.Probe == "repos" && strings.Contains(n.Detail, "MaxRepos") {
			found = true
		}
	}
	if !found {
		t.Errorf("no truncation note: %+v", notes)
	}
}

func TestScanRateLimitStops(t *testing.T) {
	f, _ := standardOrg(t)
	f.status("/repos/example-org/app/keys", http.StatusForbidden, map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1900000000"})
	assets, notes, err := Scan(context.Background(), Options{Org: "example-org", Token: testToken, BaseURL: f.srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 0 {
		t.Errorf("expected scan to stop at the rate limit, got %d assets", len(assets))
	}
	if len(notes) != 1 || notes[0].Probe != "rate-limit" || !strings.Contains(notes[0].Detail, "partial") {
		t.Errorf("notes: %+v", notes)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.requests {
		if strings.Contains(r, "/members") || strings.Contains(r, "/lib/") {
			t.Errorf("request after rate limit: %s", r)
		}
	}
	out, _ := json.Marshal(notes)
	if strings.Contains(string(out), testToken) {
		t.Error("token in notes")
	}
}

func TestPaginationLinkToOtherHostNotFollowed(t *testing.T) {
	f := newFake(t)
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("request sent to another host: %s (auth sent: %v)", r.URL, r.Header.Get("Authorization") != "")
	}))
	defer other.Close()
	f.routes["/orgs/example-org/repos"] = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", fmt.Sprintf(`<%s/steal?page=2>; rel="next"`, other.URL))
		_ = json.NewEncoder(w).Encode([]any{})
	}
	_, _, err := Scan(context.Background(), Options{Org: "example-org", Token: testToken, BaseURL: f.srv.URL})
	if err == nil || strings.Contains(err.Error(), testToken) {
		t.Errorf("want error without token, got %v", err)
	}
}

func TestScanNoToken(t *testing.T) {
	assets, notes, err := Scan(context.Background(), Options{Org: "example-org", BaseURL: "http://127.0.0.1:1"})
	if err != nil || len(assets) != 0 || len(notes) != 1 || !strings.Contains(notes[0].Detail, "no GitHub token") {
		t.Errorf("got %v %v %v", assets, notes, err)
	}
}

func TestScanOrgNotFound(t *testing.T) {
	f := newFake(t)
	_, _, err := Scan(context.Background(), Options{Org: "missing-org", Token: testToken, BaseURL: f.srv.URL})
	if err == nil || !strings.Contains(err.Error(), "not found") || strings.Contains(err.Error(), testToken) {
		t.Errorf("err = %v", err)
	}
}

func TestCheck(t *testing.T) {
	t.Run("no token", func(t *testing.T) {
		p := Check(context.Background(), Options{Org: "example-org"})
		if len(p) != 1 || !strings.Contains(p[0], "no GitHub token") {
			t.Errorf("%v", p)
		}
	})
	t.Run("org not found", func(t *testing.T) {
		f := newFake(t)
		p := Check(context.Background(), Options{Org: "missing-org", Token: testToken, BaseURL: f.srv.URL})
		if len(p) != 1 || !strings.Contains(p[0], "not found or not visible") {
			t.Errorf("%v", p)
		}
	})
	t.Run("bad token", func(t *testing.T) {
		f := newFake(t)
		p := Check(context.Background(), Options{Org: "example-org", Token: "wrong", BaseURL: f.srv.URL})
		if len(p) != 1 || !strings.Contains(p[0], "401") {
			t.Errorf("%v", p)
		}
	})
	t.Run("ready", func(t *testing.T) {
		f, _ := standardOrg(t)
		f.json("/repos/example-org/app/keys", []any{})
		if p := Check(context.Background(), Options{Org: "example-org", Token: testToken, BaseURL: f.srv.URL}); len(p) != 0 {
			t.Errorf("unexpected problems: %v", p)
		}
	})
	t.Run("missing scopes, no deploy keys, low rate limit", func(t *testing.T) {
		f, _ := standardOrg(t)
		f.routes["/orgs/example-org"] = func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-OAuth-Scopes", "public_repo")
			w.Header().Set("X-RateLimit-Remaining", "12")
			_, _ = w.Write([]byte(`{"login":"example-org"}`))
		}
		f.status("/repos/example-org/app/keys", http.StatusNotFound, nil)
		p := Check(context.Background(), Options{Org: "example-org", Token: testToken, BaseURL: f.srv.URL})
		joined := strings.Join(p, "\n")
		for _, want := range []string{"rate limit low", "repo scope", "read:org", "cannot list deploy keys"} {
			if !strings.Contains(joined, want) {
				t.Errorf("missing %q in %v", want, p)
			}
		}
		if strings.Contains(joined, testToken) {
			t.Error("token in Check output")
		}
	})
}

func TestDetectSigning(t *testing.T) {
	cases := []struct {
		src, tool, mode, alg string
		conf                 asset.Confidence
	}{
		{"- run: cosign sign --yes img", "cosign", "keyless", asset.ECDSAP256, asset.ConfidenceMedium},
		{"- run: cosign sign --key gcpkms://projects/p/locations/l/keyRings/r/cryptoKeys/k img", "cosign", "key", asset.ECDSAP256, asset.ConfidenceLow},
		{"- run: cosign sign --key=cosign.key img", "cosign", "key", asset.ECDSAP256, asset.ConfidenceLow},
		{"- uses: sigstore/cosign-installer@v3", "cosign", "unknown", asset.ECDSAP256, asset.ConfidenceLow},
		{"- uses: actions/attest-build-provenance@v2", "github-artifact-attestations", "keyless", asset.ECDSAP256, asset.ConfidenceMedium},
		{"- run: gpg --armor --detach-sign file", "gpg", "key", "RSA", asset.ConfidenceLow},
		{"- run: gpg -abs file", "gpg", "key", "RSA", asset.ConfidenceLow},
		{"- run: gpg --quick-gen-key ci rsa4096 sign && gpg --sign f", "gpg", "key", "RSA-4096", asset.ConfidenceMedium},
		{"- run: minisign -Sm file", "minisign", "key", asset.Ed25519, asset.ConfidenceMedium},
		{"- run: minisign -Vm file -P pubkey", "", "", "", ""},
		{"- run: minisign -S -m file", "minisign", "key", asset.Ed25519, asset.ConfidenceMedium},
		{"- run: notation sign registry.example.test/app@sha256:abc", "notation", "key", "RSA", asset.ConfidenceLow},
		{"- run: jarsigner -sigalg SHA384withECDSA app.jar alias", "jarsigner", "key", asset.ECDSAP256, asset.ConfidenceLow},
		{"- run: jarsigner -verify app.jar", "", "", "", ""},
		{"- run: signtool sign /f cert.pfx /p s3cret app.exe", "signtool", "key", "RSA", asset.ConfidenceLow},
		{"- run: codesign --force --sign \"$IDENTITY\" App.app", "codesign", "key", "RSA", asset.ConfidenceLow},
		{"- run: codesign --verify App.app", "", "", "", ""},
		{"- run: gpg --verify f.asc f", "", "", "", ""},
		{"- run: gpg --import key.asc", "", "", "", ""},
		{"# - run: cosign sign img", "", "", "", ""},
	}
	for _, c := range cases {
		hits := detectSigning(c.src)
		if c.tool == "" {
			if len(hits) != 0 {
				t.Errorf("%q: unexpected %+v", c.src, hits)
			}
			continue
		}
		if len(hits) != 1 {
			t.Errorf("%q: got %d hits %+v", c.src, len(hits), hits)
			continue
		}
		h := hits[0]
		if h.tool != c.tool || h.mode != c.mode || h.alg != c.alg || h.conf != c.conf || h.line != 1 {
			t.Errorf("%q: got %+v", c.src, h)
		}
		if strings.Contains(h.evidence, "s3cret") {
			t.Errorf("%q: secret in evidence %q", c.src, h.evidence)
		}
	}
}

func TestOpenPGPParse(t *testing.T) {
	if alg, bits, err := parseOpenPGPPublicKey(pgpRSA(t, 3072, 6)); err != nil || alg != "RSA-3072" || bits != 3072 {
		t.Errorf("rsa: %s %d %v", alg, bits, err)
	}
	if alg, _, err := parseOpenPGPPublicKey(pgpEd25519(6)); err != nil || alg != asset.Ed25519 {
		t.Errorf("ed25519: %s %v", alg, err)
	}
	// ECDSA P-384 without packet header.
	body := []byte{4, 0x65, 0, 0, 0, 19, 5, 0x2b, 0x81, 0x04, 0x00, 0x22, 0, 0}
	if alg, _, err := parseOpenPGPPublicKey(base64.StdEncoding.EncodeToString(body)); err != nil || alg != asset.ECDSAP384 {
		t.Errorf("p384: %s %v", alg, err)
	}
	for _, bad := range []string{"", "!!!", base64.StdEncoding.EncodeToString([]byte{0xC2, 1, 0})} {
		if _, _, err := parseOpenPGPPublicKey(bad); err == nil {
			t.Errorf("%q: want error", bad)
		}
	}
}

func TestNextLink(t *testing.T) {
	h := `<https://api.example.test/x?page=1>; rel="prev", <https://api.example.test/x?page=3>; rel="next"`
	if got := nextLink(h); got != "https://api.example.test/x?page=3" {
		t.Errorf("got %q", got)
	}
	if got := nextLink(`<https://api.example.test/x?page=1>; rel="prev"`); got != "" {
		t.Errorf("got %q", got)
	}
}

func TestRecipes(t *testing.T) {
	b, err := fix.Load()
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.Load("interim-2026-12")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		a              asset.CryptoAsset
		recipe, action string
	}{
		{asset.CryptoAsset{Location: "github:example-org/app/deploy-keys/1", Usage: asset.UsageSignature, Algorithm: asset.Ed25519,
			Attributes: map[string]string{"purpose": "deploy-key", "repo": "example-org/app", "title": "ci"}}, "github-deploy-key-replace", fix.ActionCertificates},
		{asset.CryptoAsset{Location: "github:example-org/app/deploy-keys/2", Usage: asset.UsageSignature, Algorithm: "RSA-1024", KeyBits: 1024,
			Attributes: map[string]string{"purpose": "deploy-key", "repo": "example-org/app"}}, "github-deploy-key-replace", fix.ActionCertificates},
		{asset.CryptoAsset{Location: "github:example-org/app/deploy-keys/3", Usage: asset.UsageSignature, Algorithm: asset.ECDSAP384,
			Attributes: map[string]string{"purpose": "deploy-key", "repo": "example-org/app"}}, "github-deploy-key-stopgap", fix.ActionCannotFixYet},
		{asset.CryptoAsset{Location: "github:example-org/app/.github/workflows/r.yml:3", Usage: asset.UsageCodeSigning, Algorithm: asset.ECDSAP256,
			Attributes: map[string]string{"tool": "cosign", "mode": "keyless", "repo": "example-org/app"}}, "github-sigstore-keyless", fix.ActionCannotFixYet},
		{asset.CryptoAsset{Location: "github:example-org/app/.github/workflows/r.yml:4", Usage: asset.UsageCodeSigning, Algorithm: asset.ECDSAP256,
			Attributes: map[string]string{"tool": "cosign", "mode": "key", "key_ref": "env", "repo": "example-org/app"}}, "github-cosign-key", fix.ActionCertificates},
		{asset.CryptoAsset{Location: "github:example-org/app/.github/workflows/r.yml:5", Usage: asset.UsageCodeSigning, Algorithm: "RSA",
			Attributes: map[string]string{"tool": "gpg", "mode": "key", "repo": "example-org/app"}}, "github-workflow-signing-key", fix.ActionCertificates},
		{asset.CryptoAsset{Location: "github:example-org/app/.github/workflows/r.yml:6", Usage: asset.UsageCodeSigning, Algorithm: asset.Ed25519,
			Attributes: map[string]string{"tool": "minisign", "repo": "example-org/app"}}, "github-minisign", fix.ActionCannotFixYet},
		{asset.CryptoAsset{Location: "github:user/dev-one/gpg/AAAA", Usage: asset.UsageCodeSigning, Algorithm: "RSA-2048", KeyBits: 2048,
			Attributes: map[string]string{"key_format": "openpgp", "user": "dev-one"}}, "github-gpg-member-key", fix.ActionCertificates},
		{asset.CryptoAsset{Location: "github:user/dev-one/ssh-signing/1", Usage: asset.UsageCodeSigning, Algorithm: asset.Ed25519,
			Attributes: map[string]string{"key_format": "ssh", "user": "dev-one"}}, "github-ssh-signing-key", fix.ActionCertificates},
	}
	for _, c := range cases {
		c.a.Source = asset.SourceGitHub
		c.a.Finalize()
		f := b.For(policy.Finding{Asset: c.a, Classification: p.Classify(c.a)})
		if f.RecipeID != c.recipe || f.Action != c.action {
			t.Errorf("%s %s: got %s/%s, want %s/%s", c.a.Location, c.a.Algorithm, f.RecipeID, f.Action, c.recipe, c.action)
		}
		for _, s := range append(f.Steps, f.Title) {
			if strings.Contains(s, "{") && strings.Contains(s, "}") {
				t.Errorf("%s: unfilled placeholder in %q", f.RecipeID, s)
			}
		}
	}
}

func TestTopicTags(t *testing.T) {
	got := TopicTags([]string{"go", "critical", "long-lived-data", "platform"})
	want := []string{asset.TagCritical, asset.TagLongLivedData, asset.TagWidelyDependedOn}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("TopicTags = %v, want %v", got, want)
	}
}
