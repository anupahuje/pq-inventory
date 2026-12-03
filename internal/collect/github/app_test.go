package github

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html"
	"io/fs"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
	"github.com/mvdmanish4/pq-inventory/internal/connector"
	"github.com/mvdmanish4/pq-inventory/internal/fix"
	"github.com/mvdmanish4/pq-inventory/internal/policy"
)

const (
	testAppID         = "424242"
	testInstallation  = "777"
	testInstToken     = "ghs_TESTINSTALLATIONexample000000000000001"
	testWebhookSecret = "whsec-TEST-example-0123456789abcdef"
	testClientSecret  = "clientsecret-TEST-example-fedcba9876543210"
	testArchiveToken  = "ARCHIVETEMPTOKENexample0001"
)

// memSecrets is an in-memory connector.Secrets.
type memSecrets struct {
	mu sync.Mutex
	m  map[string]string
}

func newMemSecrets() *memSecrets { return &memSecrets{m: map[string]string{}} }

func (s *memSecrets) Get(connID, name string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[connID+"/"+name]
	if !ok {
		return "", errors.New("not found")
	}
	return v, nil
}

func (s *memSecrets) Set(connID, name, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[connID+"/"+name] = value
	return nil
}

func (s *memSecrets) Delete(connID, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, connID+"/"+name)
	return nil
}

// fakeApp is a fake GitHub for a GitHub App: it verifies the App JWT with
// the App's public key, mints installation tokens, and serves read
// endpoints only to the installation token. The archive download lives on a
// second (TLS) server, as codeload.github.com does.
type fakeApp struct {
	t        *testing.T
	key      *rsa.PrivateKey
	pem      string
	api      *httptest.Server
	codeload *httptest.Server
	routes   map[string]http.HandlerFunc

	mu           sync.Mutex
	requests     []string
	mints        int
	conversions  int
	tokenTTL     time.Duration
	jwts         []string
	archive      []byte
	archiveAuth  []string // Authorization headers seen by the download host
	installOrg   string
	permissions  map[string]string
	codeConsumed bool
}

func newFakeApp(t *testing.T) *fakeApp {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeApp{t: t, key: key, routes: map[string]http.HandlerFunc{}, tokenTTL: time.Hour, installOrg: "example-org",
		permissions: map[string]string{"metadata": "read", "contents": "read", "administration": "read", "members": "read"}}
	f.pem = string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))

	f.codeload = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.archiveAuth = append(f.archiveAuth, r.Header.Get("Authorization"))
		data := f.archive
		f.mu.Unlock()
		if r.URL.Query().Get("token") != testArchiveToken {
			http.Error(w, "bad archive token", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/x-gzip")
		_, _ = w.Write(data)
	}))
	t.Cleanup(f.codeload.Close)

	f.api = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.api.Close)
	tokenCache.Lock()
	tokenCache.m = map[string]cachedToken{}
	tokenCache.Unlock()
	return f
}

// client trusts the download host's test certificate.
func (f *fakeApp) client() *http.Client { return f.codeload.Client() }

func (f *fakeApp) verifyJWT(r *http.Request) bool {
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(&f.key.PublicKey, crypto.SHA256, sum[:], sig) != nil {
		return false
	}
	var claims struct {
		Iat, Exp int64
		Iss      string
	}
	raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	if json.Unmarshal(raw, &claims) != nil || claims.Iss != testAppID {
		return false
	}
	now := time.Now().Unix()
	if claims.Iat > now || claims.Exp <= now || claims.Exp-claims.Iat > 600 {
		return false
	}
	f.mu.Lock()
	f.jwts = append(f.jwts, tok)
	f.mu.Unlock()
	return true
}

func (f *fakeApp) installationJSON(id int, org string) map[string]any {
	return map[string]any{"id": id, "account": map[string]any{"login": org}, "permissions": f.permissions,
		"repository_selection": "all", "suspended_at": nil}
}

func (f *fakeApp) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	p := r.URL.Path

	// The only two POSTs: manifest conversion and installation tokens.
	if strings.HasPrefix(p, "/app-manifests/") {
		if r.Method != http.MethodPost || r.Header.Get("Authorization") != "" {
			f.t.Errorf("conversion: %s with Authorization %q", r.Method, r.Header.Get("Authorization"))
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.conversions++
		if p != "/app-manifests/goodcode/conversions" || f.codeConsumed {
			http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
			return
		}
		f.codeConsumed = true
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": 424242, "slug": "pq-inventory-ab12cd", "name": "pq-inventory-ab12cd", "client_id": "Iv23liEXAMPLE",
			"owner": map[string]any{"login": "example-org"}, "pem": f.pem,
			"webhook_secret": testWebhookSecret, "client_secret": testClientSecret,
		})
		return
	}
	if strings.HasPrefix(p, "/app/") {
		if !f.verifyJWT(r) {
			http.Error(w, `{"message":"A JSON web token could not be decoded"}`, http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && p == "/app/installations":
			_ = json.NewEncoder(w).Encode([]any{f.installationJSON(888, "other-org"), f.installationJSON(777, f.installOrg)})
		case r.Method == http.MethodGet && p == "/app/installations/777":
			_ = json.NewEncoder(w).Encode(f.installationJSON(777, f.installOrg))
		case r.Method == http.MethodGet && p == "/app/installations/888":
			_ = json.NewEncoder(w).Encode(f.installationJSON(888, "other-org"))
		case r.Method == http.MethodPost && p == "/app/installations/777/access_tokens":
			f.mu.Lock()
			f.mints++
			ttl := f.tokenTTL
			f.mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"token": testInstToken,
				"expires_at": time.Now().Add(ttl).UTC().Format(time.RFC3339), "permissions": f.permissions})
		default:
			http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
		}
		return
	}
	if r.Method != http.MethodGet {
		f.t.Errorf("non-GET request: %s %s", r.Method, p)
		http.Error(w, "read-only", http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+testInstToken {
		http.Error(w, `{"message":"Bad credentials"}`, http.StatusUnauthorized)
		return
	}
	w.Header().Set("X-RateLimit-Remaining", "4999")
	if h, ok := f.routes[p]; ok {
		h(w, r)
		return
	}
	http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
}

func (f *fakeApp) json(path string, v any) {
	f.routes[path] = func(w http.ResponseWriter, r *http.Request) { _ = json.NewEncoder(w).Encode(v) }
}

func (f *fakeApp) count(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, r := range f.requests {
		if strings.HasPrefix(r, prefix) {
			n++
		}
	}
	return n
}

type tarEntry struct {
	name string
	body string
	typ  byte
}

func tarball(t *testing.T, top string, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		h := &tar.Header{Name: top + e.name, Mode: 0o644, Typeflag: typ}
		if typ == tar.TypeXGlobalHeader {
			// git archive starts with a global header holding the commit id.
			h = &tar.Header{Name: "pax_global_header", Typeflag: typ, PAXRecords: map[string]string{"comment": "0123abc0123abc0123abc0123abc0123abc0123a"}}
		}
		if typ == tar.TypeReg {
			h.Size = int64(len(e.body))
		} else if typ == tar.TypeSymlink {
			h.Linkname = e.body
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if typ == tar.TypeReg {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

const goSource = `package main

import (
	"crypto/rand"
	"crypto/rsa"
)

func main() {
	_, _ = rsa.GenerateKey(rand.Reader, 2048)
}
`

// appOrg sets up an installation with two repositories. repo "app" has
// deploy keys, releases with signature files and an archive; repo "empty"
// has no content.
func appOrg(t *testing.T) (*fakeApp, testKeys, string) {
	f := newFakeApp(t)
	k := newTestKeys(t)

	leaked, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	leakedPEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(leaked)}))

	f.json("/installation/repositories", map[string]any{"total_count": 2, "repositories": []any{
		map[string]any{"name": "app", "full_name": "example-org/app", "default_branch": "main", "size": 120,
			"visibility": "private", "private": true, "topics": []string{"critical"}, "owner": map[string]any{"login": "example-org"}},
		map[string]any{"name": "empty", "full_name": "example-org/empty", "default_branch": "main", "size": 0,
			"owner": map[string]any{"login": "example-org"}},
	}})
	f.json("/repos/example-org/app/keys", []any{
		map[string]any{"id": 1, "key": k.ed, "title": "ci deploy", "read_only": true},
	})
	f.json("/repos/example-org/empty/keys", []any{})
	f.json("/repos/example-org/app/releases", []any{
		map[string]any{"tag_name": "v9.9.9-draft", "draft": true, "assets": []any{map[string]any{"name": "draft.minisig"}}},
		map[string]any{"tag_name": "v2.0.0", "assets": []any{
			map[string]any{"name": "app_linux_amd64.tar.gz"},
			map[string]any{"name": "app_linux_amd64.tar.gz.sigstore.json"},
			map[string]any{"name": "app_darwin_arm64.tar.gz"},
			map[string]any{"name": "app_darwin_arm64.tar.gz.sigstore.json"},
			map[string]any{"name": "checksums.txt"},
			map[string]any{"name": "checksums.txt.asc"},
			map[string]any{"name": "multiple.intoto.jsonl"},
			map[string]any{"name": "history.bundle"}, // a git bundle, not a signature
			map[string]any{"name": "release-signing-key.asc"},
		}},
		map[string]any{"tag_name": "v1.0.0", "assets": []any{
			map[string]any{"name": "app.tar.gz"},
			map[string]any{"name": "app.tar.gz.minisig"},
			map[string]any{"name": "app.tar.gz.sig"},
			map[string]any{"name": "app.tar.gz.pem"},
			map[string]any{"name": "checksums.txt.asc"},
			map[string]any{"name": "tool.exe"},
			map[string]any{"name": "tool.exe.sig"},
		}},
	})
	f.json("/repos/example-org/empty/releases", []any{})
	f.routes["/repos/example-org/app/tarball/main"] = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", f.codeload.URL+"/example-org/app/legacy.tar.gz/refs/heads/main?token="+testArchiveToken)
		w.WriteHeader(http.StatusFound)
	}
	f.archive = tarball(t, "example-org-app-0123abc/", []tarEntry{
		{name: "pax_global_header", typ: tar.TypeXGlobalHeader},
		{name: "", typ: tar.TypeDir},
		{name: "go.mod", body: "module example.com/app\n\ngo 1.22\n"},
		{name: "cmd/server/main.go", body: goSource},
		{name: "deploy/id_rsa.pem", body: leakedPEM},
		{name: "node_modules/leftpad/index.js", body: "const crypto = require('crypto');\ncrypto.generateKeyPairSync('rsa', {modulusLength: 1024});\n"},
		{name: "vendor/example.com/x/x.go", body: goSource},
		{name: "assets/logo.png", body: "\x89PNG\x00\x00\x00binary"},
		{name: "big/data.json", body: strings.Repeat("a", 2<<20+1)},
		{name: "link.go", body: "cmd/server/main.go", typ: tar.TypeSymlink},
		{name: "../escape.go", body: goSource},
		{name: "package.json", body: `{"name":"app","dependencies":{"node-forge":"1.3.1"}}`},
		{name: ".github/workflows/release.yml", body: releaseYML},
	})

	f.json("/orgs/example-org/members", []any{map[string]any{"login": "dev-one"}})
	f.json("/users/dev-one/ssh_signing_keys", []any{})
	f.json("/users/dev-one/gpg_keys", []any{})
	last := "2026-11-20T10:00:00Z"
	f.json("/users/dev-one/keys", []any{
		map[string]any{"id": 31, "key": k.rsa2048, "created_at": "2021-01-01T00:00:00Z", "last_used": last},
		map[string]any{"id": 32, "key": k.ed},
	})
	return f, k, leakedPEM
}

func appConn(f *fakeApp, withInstallation bool) (connector.Connection, connector.Deps, *memSecrets) {
	sec := newMemSecrets()
	c := connector.Connection{ID: "conn-1", Kind: "github", Name: "example-org",
		Config: map[string]string{cfgOrg: "example-org", cfgAppID: testAppID, cfgAppSlug: "pq-inventory-ab12cd", cfgAPIURL: f.api.URL}}
	if withInstallation {
		c.Config[cfgInstallationID] = testInstallation
	}
	_ = sec.Set(c.ID, secretPrivateKey, f.pem)
	_ = sec.Set(c.ID, secretWebhookSecret, testWebhookSecret)
	_ = sec.Set(c.ID, secretClientSecret, testClientSecret)
	return c, connector.Deps{Secrets: sec, HTTP: f.client(), BaseURL: "http://127.0.0.1:8765"}, sec
}

// fakePackages stands in for packages.Scan: it reports one library asset
// for package.json, located relative to the tree, as the contract says.
func fakePackages(t *testing.T) {
	old := scanPackages
	scanPackages = func(fsys fs.FS) ([]asset.CryptoAsset, []asset.Note) {
		if _, err := fs.Stat(fsys, "package.json"); err != nil {
			return nil, nil
		}
		if _, err := fs.Stat(fsys, "node_modules/leftpad/index.js"); err == nil {
			t.Error("node_modules reached the package scanner")
		}
		// Like the real scanner: no Source, no ID. The caller sets both.
		a := asset.CryptoAsset{Location: "package.json:1", Path: "package.json", Line: 1,
			Usage: asset.UsageLibrary, Algorithm: "RSA", Product: "node-forge 1.3.1",
			Evidence: asset.Evidence{Observed: "node-forge 1.3.1 in package.json"}}
		return []asset.CryptoAsset{a}, []asset.Note{{Target: "package.json", Probe: "packages", Detail: "no lockfile"}}
	}
	t.Cleanup(func() { scanPackages = old })
}

func TestAppJWTFormat(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	tok, err := appJWT(key, testAppID, now)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("JWT has %d parts", len(parts))
	}
	for _, p := range parts {
		if strings.ContainsAny(p, "+/=") {
			t.Errorf("part is not unpadded base64url: %q", p)
		}
	}
	hdr, _ := base64.RawURLEncoding.DecodeString(parts[0])
	var h map[string]string
	if json.Unmarshal(hdr, &h) != nil || h["alg"] != "RS256" || h["typ"] != "JWT" || len(h) != 2 {
		t.Errorf("header = %s", hdr)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatal(err)
	}
	if claims["iss"] != testAppID {
		t.Errorf("iss = %v", claims["iss"])
	}
	if iat := int64(claims["iat"].(float64)); iat != now.Unix()-60 {
		t.Errorf("iat = %d, want 60 s before now", iat)
	}
	if exp := int64(claims["exp"].(float64)); exp != now.Unix()+540 {
		t.Errorf("exp = %d, want 9 minutes after now", exp)
	}
	if len(claims) != 3 {
		t.Errorf("claims = %v", claims)
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, sum[:], sig); err != nil {
		t.Errorf("signature does not verify: %v", err)
	}
}

func TestParseAppKey(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(key)
	for name, blk := range map[string]*pem.Block{
		"pkcs1": {Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)},
		"pkcs8": {Type: "PRIVATE KEY", Bytes: pkcs8},
	} {
		got, err := parseAppKey("\n" + string(pem.EncodeToMemory(blk)) + "\n")
		if err != nil || !got.Equal(key) {
			t.Errorf("%s: %v", name, err)
		}
	}
	secret := "-----BEGIN RSA PRIVATE KEY-----\nTk9UQUtFWVNFQ1JFVA==\n-----END RSA PRIVATE KEY-----"
	for _, bad := range []string{"", "not pem", secret} {
		_, err := parseAppKey(bad)
		if err == nil {
			t.Errorf("parseAppKey(%q) succeeded", bad)
		} else if bad != "" && strings.Contains(err.Error(), "Tk9UQUtFWVNFQ1JFVA") {
			t.Errorf("error quotes the key: %v", err)
		}
	}
}

func TestInstallationTokenCaching(t *testing.T) {
	f := newFakeApp(t)
	key, _ := parseAppKey(f.pem)
	opt := Options{Org: "example-org", BaseURL: f.api.URL, HTTP: f.client()}
	ctx := context.Background()

	a1, err := newAppAuth(opt, testAppID, "", key)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		tok, err := a1.token(ctx)
		if err != nil || tok != testInstToken {
			t.Fatalf("token: %q %v", tok, err)
		}
	}
	// No installation id stored: found by organization, once.
	if n := f.count("GET /app/installations"); n != 1 {
		t.Errorf("installation lookups = %d, want 1", n)
	}
	if f.mints != 1 {
		t.Errorf("tokens minted = %d, want 1", f.mints)
	}

	// A second connector instance for the same installation reuses it.
	a2, _ := newAppAuth(opt, testAppID, testInstallation, key)
	if _, err := a2.token(ctx); err != nil {
		t.Fatal(err)
	}
	if f.mints != 1 {
		t.Errorf("tokens minted after a second instance = %d, want 1", f.mints)
	}

	// 54 minutes in: more than 5 minutes left, still cached.
	a2.now = func() time.Time { return time.Now().Add(54 * time.Minute) }
	if _, err := a2.token(ctx); err != nil {
		t.Fatal(err)
	}
	if f.mints != 1 {
		t.Errorf("tokens minted at 54 min = %d, want 1", f.mints)
	}
	// Inside the 5-minute window before expiry: renewed. The cached expiry
	// is moved instead of the clock, because the fake checks the JWT's times
	// against the real clock.
	a2.now = time.Now
	tokenCache.Lock()
	for k, v := range tokenCache.m {
		v.expires = time.Now().Add(4 * time.Minute)
		tokenCache.m[k] = v
	}
	tokenCache.Unlock()
	if _, err := a2.token(ctx); err != nil {
		t.Fatal(err)
	}
	if f.mints != 2 {
		t.Errorf("tokens minted inside the renewal window = %d, want 2", f.mints)
	}

	// Not installed on the organization.
	a4, _ := newAppAuth(Options{Org: "third-org", BaseURL: f.api.URL, HTTP: f.client()}, testAppID, "", key)
	if _, err := a4.token(ctx); !errors.Is(err, errNotInstalled) {
		t.Errorf("err = %v, want errNotInstalled", err)
	}
}

func TestClientRefusesWrites(t *testing.T) {
	f := newFakeApp(t)
	c, err := newClient(Options{Token: "x", BaseURL: f.api.URL})
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		if _, err := c.send(context.Background(), m, c.url("/repos/example-org/app/keys", nil), nil); err == nil || !strings.Contains(err.Error(), "read-only") {
			t.Errorf("%s: err = %v", m, err)
		}
	}
	if len(f.requests) != 0 {
		t.Errorf("requests reached the server: %v", f.requests)
	}
}

func collectApp(t *testing.T) (*fakeApp, testKeys, string, connector.Connection, connector.Result) {
	t.Helper()
	f, k, leaked := appOrg(t)
	fakePackages(t)
	c, d, _ := appConn(f, false)
	g, err := New(c, d)
	if err != nil {
		t.Fatal(err)
	}
	if g.Kind() != "github" {
		t.Errorf("Kind = %q", g.Kind())
	}
	res, err := g.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return f, k, leaked, c, res
}

func TestCollectThroughApp(t *testing.T) {
	f, _, _, _, res := collectApp(t)
	got := byLocation(res.Assets)
	for _, a := range res.Assets {
		t.Logf("%-55s %-8s %-14s %-11s %s", a.Location, a.Source, a.Usage, a.Algorithm, a.Confidence)
	}
	for _, n := range res.Notes {
		t.Logf("note %s [%s] %s", n.Target, n.Probe, n.Detail)
	}

	// Code from the archive: location "<owner>/<repo>/<path>:<line>", path
	// relative to the repository, attribute repo, repo recipes still apply.
	code, ok := got["example-org/app/cmd/server/main.go:9"]
	if !ok {
		t.Fatal("missing code asset example-org/app/cmd/server/main.go:9")
	}
	if code.Source != asset.SourceRepo || code.Path != "cmd/server/main.go" || code.Line != 9 || code.Algorithm != "RSA-2048" ||
		code.Attributes["repo"] != "example-org/app" || code.Attributes["repo_visibility"] != "private" {
		t.Errorf("code asset: %+v", code)
	}
	if len(code.Tags) != 1 || code.Tags[0] != asset.TagCritical || code.TagSources[asset.TagCritical] != "repository topic" {
		t.Errorf("code asset tags: %v %v", code.Tags, code.TagSources)
	}
	if code.ID != asset.MakeID(asset.SourceRepo, code.Location, code.Usage, code.Algorithm) {
		t.Errorf("code asset ID does not match its location")
	}
	if a, ok := got["example-org/app/go.mod:3"]; !ok || a.Algorithm != asset.X25519 || a.Path != "go.mod" {
		t.Errorf("go.mod asset: %+v", a)
	}
	if a, ok := got["example-org/app/deploy/id_rsa.pem:1"]; !ok || a.Attributes["private_key_in_repo"] != "true" {
		t.Errorf("committed private key asset: %+v", a)
	}
	// Package scanner output, prefixed the same way.
	pkg, ok := got["example-org/app/package.json:1"]
	if !ok {
		t.Fatal("missing package asset example-org/app/package.json:1")
	}
	if pkg.Source != asset.SourceRepo || pkg.ID == "" || pkg.Usage != asset.UsageLibrary || pkg.Path != "package.json" || pkg.Attributes["repo"] != "example-org/app" ||
		pkg.ID != asset.MakeID(pkg.Source, pkg.Location, pkg.Usage, pkg.Algorithm) || len(pkg.Tags) != 1 {
		t.Errorf("package asset: %+v", pkg)
	}
	for loc := range got {
		for _, bad := range []string{"node_modules", "vendor/", "big/", "logo.png", "link.go", "escape.go"} {
			if strings.Contains(loc, bad) {
				t.Errorf("excluded or unsafe path was scanned: %s", loc)
			}
		}
	}

	// Workflow signing steps come from the archive, not the contents API.
	if a, ok := got["github:example-org/app/.github/workflows/release.yml:9"]; !ok || a.Attributes["tool"] != "cosign" || a.Source != asset.SourceGitHub {
		t.Errorf("workflow asset from the archive: %+v", a)
	}
	if n := f.count("GET /repos/example-org/app/contents"); n != 0 {
		t.Errorf("contents API called %d times although the archive was read", n)
	}

	// Release signatures: one per kind, from the newest release with it.
	type rel struct {
		alg, tool, mode, release, file string
		conf                           asset.Confidence
	}
	for kind, w := range map[string]rel{
		"sigstore-bundle":    {asset.ECDSAP256, "cosign", "keyless", "v2.0.0", "app_linux_amd64.tar.gz.sigstore.json", asset.ConfidenceMedium},
		"in-toto-provenance": {asset.ECDSAP256, "slsa-provenance", "keyless", "v2.0.0", "multiple.intoto.jsonl", asset.ConfidenceMedium},
		"openpgp":            {"unknown", "gpg", "key", "v2.0.0", "checksums.txt.asc", asset.ConfidenceLow},
		"minisign":           {asset.Ed25519, "minisign", "key", "v1.0.0", "app.tar.gz.minisig", asset.ConfidenceHigh},
		"cosign-certificate": {asset.ECDSAP256, "cosign", "keyless", "v1.0.0", "app.tar.gz.sig", asset.ConfidenceMedium},
		"detached-signature": {"unknown", "unknown", "unknown", "v1.0.0", "tool.exe.sig", asset.ConfidenceLow},
	} {
		a, ok := got["github:example-org/app/release-signatures/"+kind]
		if !ok {
			t.Errorf("missing release signature asset %s", kind)
			continue
		}
		if a.Algorithm != w.alg || a.Attributes["tool"] != w.tool || a.Attributes["mode"] != w.mode || a.Attributes["release"] != w.release ||
			a.Attributes["example_file"] != w.file || a.Confidence != w.conf || a.Usage != asset.UsageCodeSigning ||
			asset.SystemType(a) != asset.SystemCodeSigning || a.Attributes["purpose"] != "release-signing" {
			t.Errorf("%s: %+v", kind, a)
		}
	}
	if a := got["github:example-org/app/release-signatures/sigstore-bundle"]; a.Attributes["files"] != "2" || a.Attributes["algorithm_basis"] == "" {
		t.Errorf("sigstore bundle attributes: %v", a.Attributes)
	}
	if _, ok := got["github:example-org/app/release-signatures/cosign-bundle"]; ok {
		t.Error("a git bundle was reported as a cosign bundle")
	}

	// Members' SSH authentication keys.
	u, ok := got["github:user/dev-one/ssh-keys/31"]
	if !ok {
		t.Fatal("missing user SSH key asset")
	}
	if u.Algorithm != "RSA-2048" || u.Owner != "@dev-one" || u.Attributes["purpose"] != "user-ssh-key" || asset.SystemType(u) != asset.SystemSSH ||
		u.Usage != asset.UsageSignature || u.Fingerprint == "" || u.Attributes["last_used"] == "" {
		t.Errorf("user SSH key: %+v", u)
	}
	if a, ok := got["github:user/dev-one/ssh-keys/32"]; !ok || a.Algorithm != asset.Ed25519 {
		t.Errorf("user SSH key 32: %+v", a)
	}
	if a, ok := got["github:example-org/app/deploy-keys/1"]; !ok || a.Algorithm != asset.Ed25519 {
		t.Errorf("deploy key: %+v", a)
	}

	// One token for the whole run, no writes, and the download host never
	// saw a credential.
	if f.mints != 1 {
		t.Errorf("tokens minted = %d, want 1", f.mints)
	}
	for _, r := range f.requests {
		if !strings.HasPrefix(r, "GET ") && r != "POST /app/installations/777/access_tokens" {
			t.Errorf("unexpected write: %s", r)
		}
	}
	if len(f.archiveAuth) != 1 || f.archiveAuth[0] != "" {
		t.Errorf("Authorization headers sent to the download host: %q", f.archiveAuth)
	}
	// The empty repository costs no archive or contents request.
	if n := f.count("GET /repos/example-org/empty/tarball") + f.count("GET /repos/example-org/empty/contents"); n != 0 {
		t.Errorf("empty repository: %d content requests", n)
	}
	var sawOversize bool
	for _, n := range res.Notes {
		if n.Target == "github:example-org/app" && strings.Contains(n.Detail, "larger than 2 MiB") {
			sawOversize = true
		}
		if n.Target == "example-org/app/package.json" && n.Probe == "packages" {
			continue
		}
	}
	if !sawOversize {
		t.Error("no note for the file over the size limit")
	}
}

// A rate limit in the middle of a run stops it cleanly: what was read is
// returned with a note that says the results are partial.
func TestCollectStopsOnRateLimit(t *testing.T) {
	f, _, _ := appOrg(t)
	fakePackages(t)
	f.routes["/repos/example-org/app/releases"] = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.Header().Set("X-RateLimit-Reset", "1800000000")
		w.WriteHeader(http.StatusForbidden)
	}
	c, d, _ := appConn(f, true)
	g, _ := New(c, d)
	res, err := g.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Assets) != 1 || res.Assets[0].Location != "github:example-org/app/deploy-keys/1" {
		t.Errorf("assets before the stop: %+v", res.Assets)
	}
	last := res.Notes[len(res.Notes)-1]
	if last.Probe != "rate-limit" || !strings.Contains(last.Detail, "results are partial") {
		t.Errorf("last note: %+v", last)
	}
	if f.count("GET /repos/example-org/app/tarball")+f.count("GET /orgs/") != 0 {
		t.Errorf("requests continued after the rate limit: %v", f.requests)
	}

	// A cancelled context returns nothing usable.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := g.Collect(ctx); err == nil {
		t.Error("Collect with a cancelled context returned no error")
	}
}

// TestNoSecretsLeak checks that no key, token or secret reaches the JSON of
// assets, notes, problems or the connection, or anything logged.
func TestNoSecretsLeak(t *testing.T) {
	var logs bytes.Buffer
	oldOut, oldFlags := log.Writer(), log.Flags()
	log.SetOutput(&logs)
	oldSlog := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() {
		log.SetOutput(oldOut)
		log.SetFlags(oldFlags)
		slog.SetDefault(oldSlog)
	})

	f, _, leaked := appOrg(t)
	fakePackages(t)
	// Error paths that echo the credential back in the body.
	echo := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
			fmt.Fprintf(w, `{"message":"denied for %s"}`, r.Header.Get("Authorization"))
		}
	}
	f.routes["/repos/example-org/app/keys"] = echo(http.StatusForbidden)
	f.routes["/repos/example-org/app/releases"] = echo(http.StatusInternalServerError)
	f.routes["/users/dev-one/gpg_keys"] = echo(http.StatusBadGateway)
	// And a response that is not JSON but contains the token.
	f.routes["/users/dev-one/ssh_signing_keys"] = func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<html>%s</html>`, r.Header.Get("Authorization"))
	}

	c, d, _ := appConn(f, true)
	g, err := New(c, d)
	if err != nil {
		t.Fatal(err)
	}
	problems := g.Check(context.Background())
	res, err := g.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Assets) == 0 || len(res.Notes) == 0 {
		t.Fatalf("assets %d notes %d", len(res.Assets), len(res.Notes))
	}

	// A download that fails: the error must not carry the download URL.
	f.mu.Lock()
	f.archive = []byte("not gzip " + testArchiveToken)
	f.mu.Unlock()
	res2, err := g.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// And a download host that is down.
	f.codeload.Close()
	res3, err := g.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var archiveNotes int
	for _, n := range append(res2.Notes, res3.Notes...) {
		if n.Probe == "code" {
			archiveNotes++
		}
	}
	if archiveNotes < 2 {
		t.Errorf("expected a code note for each failed download, got %d", archiveNotes)
	}

	out, err := json.Marshal(map[string]any{"problems": problems, "result": res, "result2": res2, "result3": res3, "connection": c, "guide": Guide()})
	if err != nil {
		t.Fatal(err)
	}
	haystack := string(out) + logs.String()

	secrets := map[string]string{
		"installation token": testInstToken,
		"webhook secret":     testWebhookSecret,
		"client secret":      testClientSecret,
		"archive URL token":  testArchiveToken,
		"PEM header":         "PRIVATE KEY-----",
	}
	for i, line := range strings.Split(strings.TrimSpace(f.pem), "\n") {
		if !strings.HasPrefix(line, "-----") {
			secrets[fmt.Sprintf("App key line %d", i)] = line
		}
	}
	for i, line := range strings.Split(strings.TrimSpace(leaked), "\n") {
		if !strings.HasPrefix(line, "-----") {
			secrets[fmt.Sprintf("committed key line %d", i)] = line
		}
	}
	f.mu.Lock()
	for i, j := range f.jwts {
		secrets[fmt.Sprintf("App JWT %d", i)] = j
		secrets[fmt.Sprintf("App JWT %d signature", i)] = j[strings.LastIndex(j, ".")+1:]
	}
	f.mu.Unlock()
	if len(f.jwts) == 0 {
		t.Fatal("no JWT was sent")
	}
	for name, s := range secrets {
		if strings.Contains(haystack, s) {
			t.Errorf("%s appears in output or logs", name)
		}
	}
	if strings.Contains(haystack, "Bearer ") {
		t.Error("an Authorization value appears in output or logs")
	}
	if logs.Len() != 0 {
		t.Errorf("the collector logged: %s", logs.String())
	}
	for k := range c.Config {
		switch k {
		case cfgOrg, cfgAppID, cfgAppSlug, cfgInstallationID, cfgAPIURL:
		default:
			t.Errorf("unexpected Config key %q", k)
		}
	}
}

func TestCheckApp(t *testing.T) {
	f, _, _ := appOrg(t)
	c, d, sec := appConn(f, false)
	g, _ := New(c, d)
	if p := g.Check(context.Background()); len(p) != 0 {
		t.Errorf("problems on a healthy installation: %+v", p)
	}

	// Missing permissions are named one by one.
	f.permissions = map[string]string{"metadata": "read", "contents": "read"}
	p := g.Check(context.Background())
	if len(p) != 2 || !strings.Contains(p[0].Detail, "Administration") || !strings.Contains(p[1].Detail, "Members") || p[0].Fix == "" {
		t.Errorf("permission problems: %+v", p)
	}
	f.permissions = map[string]string{"metadata": "read", "contents": "read", "administration": "read", "members": "read"}

	// No repositories.
	f.json("/installation/repositories", map[string]any{"total_count": 0, "repositories": []any{}})
	if p := g.Check(context.Background()); len(p) != 1 || !strings.Contains(p[0].Detail, "0 repositories") {
		t.Errorf("zero repositories: %+v", p)
	}

	// Low rate limit.
	f.routes["/installation/repositories"] = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-RateLimit-Remaining", "12")
		w.Header().Set("X-RateLimit-Reset", "1800000000")
		_ = json.NewEncoder(w).Encode(map[string]any{"total_count": 2, "repositories": []any{}})
	}
	if p := g.Check(context.Background()); len(p) != 1 || !strings.Contains(p[0].Detail, "rate limit low: 12") {
		t.Errorf("rate limit: %+v", p)
	}

	// Not installed on the organization.
	f.installOrg = "someone-else"
	g2, _ := New(c, d)
	p = g2.Check(context.Background())
	if len(p) != 1 || !strings.Contains(p[0].Detail, "not installed") || !strings.Contains(p[0].Fix, "/apps/pq-inventory-ab12cd/installations/new") {
		t.Errorf("not installed: %+v", p)
	}
	if _, err := g2.Collect(context.Background()); err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Errorf("Collect when not installed: %v", err)
	}

	// Key missing from the secret store.
	_ = sec.Delete(c.ID, secretPrivateKey)
	p = g.Check(context.Background())
	if len(p) != 1 || !strings.Contains(p[0].Detail, "private key") {
		t.Errorf("missing key: %+v", p)
	}

	// Nothing configured at all.
	g3, _ := New(connector.Connection{ID: "conn-2", Kind: "github", Config: map[string]string{cfgOrg: "example-org"}}, d)
	p = g3.Check(context.Background())
	if len(p) != 1 || !strings.Contains(p[0].Fix, "/connect/github/start?org=example-org") {
		t.Errorf("nothing configured: %+v", p)
	}
	if _, err := New(connector.Connection{Kind: "github"}, d); err == nil {
		t.Error("New accepted a connection without an organization")
	}
}

func TestTokenFallback(t *testing.T) {
	f, _ := standardOrg(t)
	sec := newMemSecrets()
	c := connector.Connection{ID: "conn-pat", Kind: "github", Name: "example-org",
		Config: map[string]string{cfgOrg: "example-org", cfgAPIURL: f.srv.URL}}
	_ = sec.Set(c.ID, secretToken, testToken)
	g, err := New(c, connector.Deps{Secrets: sec})
	if err != nil {
		t.Fatal(err)
	}
	res, err := g.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Notes) == 0 || res.Notes[0].Probe != "auth" || !strings.Contains(res.Notes[0].Detail, "using a personal token") {
		t.Errorf("first note: %+v", res.Notes)
	}
	got := byLocation(res.Assets)
	if _, ok := got["github:example-org/app/deploy-keys/1"]; !ok {
		t.Error("token fallback found no deploy keys")
	}
	if _, ok := got["github:example-org/app/.github/workflows/release.yml:9"]; !ok {
		t.Error("token fallback did not fall back to the contents API for workflows")
	}
	out, _ := json.Marshal(res)
	if strings.Contains(string(out), testToken) {
		t.Error("token in result")
	}
	for _, p := range g.Check(context.Background()) {
		if !strings.Contains(p.Detail, "using a personal token") {
			t.Errorf("problem not marked as token mode: %+v", p)
		}
	}
}

func TestReadArchiveLimits(t *testing.T) {
	data := tarball(t, "top/", []tarEntry{
		{name: "a.go", body: goSource},
		{name: "b.go", body: goSource},
		{name: "c.go", body: goSource},
	})
	oldFiles, oldBytes := maxTreeFiles, maxArchiveBytes
	t.Cleanup(func() { maxTreeFiles, maxArchiveBytes = oldFiles, oldBytes })

	maxTreeFiles = 2
	tree, st, err := readArchive(bytes.NewReader(data), nil)
	if err != nil || st.files != 2 || st.truncated == "" || len(tree.files) != 2 {
		t.Errorf("file limit: files %d truncated %q err %v", st.files, st.truncated, err)
	}
	maxTreeFiles = oldFiles

	maxArchiveBytes = 40 // less than the archive
	tree, st, err = readArchive(bytes.NewReader(data), nil)
	if err != nil || !strings.Contains(st.truncated, "compressed") || tree == nil {
		t.Errorf("compressed limit: truncated %q err %v", st.truncated, err)
	}
	maxArchiveBytes = oldBytes

	if _, _, err := readArchive(strings.NewReader("plain text"), nil); err == nil {
		t.Error("non-gzip input accepted")
	}
	// The tree is a usable fs.FS.
	tree, _, _ = readArchive(bytes.NewReader(tarball(t, "top/", []tarEntry{{name: "x/y/z.txt", body: "hi"}, {name: "x/w.txt", body: "yo"}})), nil)
	var walked []string
	_ = fs.WalkDir(tree, ".", func(p string, d fs.DirEntry, err error) error {
		walked = append(walked, p)
		return err
	})
	if strings.Join(walked, " ") != ". x x/w.txt x/y x/y/z.txt" {
		t.Errorf("walk = %v", walked)
	}
	if b, err := fs.ReadFile(tree, "x/y/z.txt"); err != nil || string(b) != "hi" {
		t.Errorf("ReadFile: %q %v", b, err)
	}
}

func TestClassifyReleaseAssets(t *testing.T) {
	kinds, example, count := classifyReleaseAssets([]string{
		"cosign.pub", "app.tar.gz", "app.tar.gz.sig", "sbom.spdx.json", "app.tar.gz.bundle", "keys.asc", "tool", "tool.crt",
	})
	var got []string
	for _, k := range kinds {
		got = append(got, fmt.Sprintf("%s=%s(%d)", k.format, example[k.format], count[k.format]))
	}
	want := "cosign-key=app.tar.gz.sig(1) cosign-bundle=app.tar.gz.bundle(1) cosign-certificate=tool.crt(1)"
	if strings.Join(got, " ") != want {
		t.Errorf("got  %s\nwant %s", strings.Join(got, " "), want)
	}
	if k, _, _ := classifyReleaseAssets([]string{"app.zip", "README.md", "app.pem"}); len(k) != 0 {
		t.Errorf("plain files classified as signatures: %+v", k)
	}
}

// --- manifest flow ---

type flowFixture struct {
	f       *fakeApp
	fl      *flow
	mux     *http.ServeMux
	sec     *memSecrets
	saved   []connector.Connection
	rescans []string
}

func newFlowFixture(t *testing.T) *flowFixture {
	fx := &flowFixture{f: newFakeApp(t), sec: newMemSecrets(), mux: http.NewServeMux()}
	registry.mu.Lock()
	registry.apps = map[string]string{}
	registry.mu.Unlock()
	save := func(c connector.Connection) (connector.Connection, error) {
		if c.ID == "" {
			c.ID = fmt.Sprintf("conn-%d", len(fx.saved)+1)
		}
		// Keep a JSON copy, as a store would.
		b, _ := json.Marshal(c)
		var cp connector.Connection
		_ = json.Unmarshal(b, &cp)
		fx.saved = append(fx.saved, cp)
		return c, nil
	}
	d := connector.Deps{Secrets: fx.sec, BaseURL: "http://127.0.0.1:8765", HTTP: fx.f.client()}
	fx.fl = newFlow(d, save, func(id string) { fx.rescans = append(fx.rescans, id) }, fx.f.api.URL, "https://github.example.test")
	fx.fl.register(fx.mux)
	return fx
}

func (fx *flowFixture) get(target string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	fx.mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec
}

var (
	reAction   = regexp.MustCompile(`action="([^"]+)"`)
	reManifest = regexp.MustCompile(`name="manifest" value="([^"]+)"`)
)

// startFlow runs step 1 and returns the state GitHub would send back.
func (fx *flowFixture) startFlow(t *testing.T) (state string, m manifest) {
	t.Helper()
	rec := fx.get("/connect/github/start?org=example-org")
	if rec.Code != http.StatusOK {
		t.Fatalf("start: HTTP %d %s", rec.Code, rec.Body)
	}
	body := rec.Body.String()
	am := reAction.FindStringSubmatch(body)
	mm := reManifest.FindStringSubmatch(body)
	if am == nil || mm == nil {
		t.Fatalf("start page has no form: %s", body)
	}
	action, err := url.Parse(html.UnescapeString(am[1]))
	if err != nil {
		t.Fatal(err)
	}
	if action.Scheme+"://"+action.Host+action.Path != "https://github.example.test/organizations/example-org/settings/apps/new" {
		t.Errorf("form action = %s", action)
	}
	if err := json.Unmarshal([]byte(html.UnescapeString(mm[1])), &m); err != nil {
		t.Fatalf("manifest is not JSON: %v", err)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "form-action https://github.example.test") {
		t.Errorf("CSP = %q", csp)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("start page is cacheable")
	}
	return action.Query().Get("state"), m
}

func TestManifestFlow(t *testing.T) {
	fx := newFlowFixture(t)
	state, m := fx.startFlow(t)

	// The manifest: private, read-only, no events, webhook off.
	if len(state) < 32 {
		t.Errorf("state too short: %q", state)
	}
	if !regexp.MustCompile(`^pq-inventory-[0-9a-f]{6}$`).MatchString(m.Name) || m.URL != homepageURL || m.Public ||
		m.RedirectURL != "http://127.0.0.1:8765/connect/github/callback" || m.SetupURL != "http://127.0.0.1:8765/connect/github/installed" {
		t.Errorf("manifest: %+v", m)
	}
	if m.HookAttributes.Active || m.HookAttributes.URL == "" || len(m.DefaultEvents) != 0 {
		t.Errorf("webhook must be off and no events subscribed: %+v %v", m.HookAttributes, m.DefaultEvents)
	}
	wantPerms := map[string]string{"metadata": "read", "contents": "read", "administration": "read", "members": "read"}
	if fmt.Sprint(m.DefaultPermissions) != fmt.Sprint(wantPerms) {
		t.Errorf("permissions = %v, want %v", m.DefaultPermissions, wantPerms)
	}

	// Wrong, missing and bad-code callbacks do nothing.
	for _, target := range []string{
		"/connect/github/callback?code=goodcode&state=" + strings.Repeat("0", 48),
		"/connect/github/callback?code=goodcode",
	} {
		if rec := fx.get(target); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: HTTP %d", target, rec.Code)
		}
	}
	if fx.f.conversions != 0 || len(fx.saved) != 0 || len(fx.sec.m) != 0 {
		t.Fatalf("a callback with a bad state had effects: conversions %d saved %d secrets %d", fx.f.conversions, len(fx.saved), len(fx.sec.m))
	}

	// The real callback.
	rec := fx.get("/connect/github/callback?code=goodcode&state=" + state)
	if rec.Code != http.StatusFound {
		t.Fatalf("callback: HTTP %d %s", rec.Code, rec.Body)
	}
	loc, _ := url.Parse(rec.Header().Get("Location"))
	if loc.Scheme+"://"+loc.Host+loc.Path != "https://github.example.test/apps/pq-inventory-ab12cd/installations/new" {
		t.Errorf("redirect = %s", loc)
	}
	installState := loc.Query().Get("state")
	if installState == "" || installState == state {
		t.Errorf("install state = %q", installState)
	}
	if fx.f.conversions != 1 || len(fx.saved) != 1 {
		t.Fatalf("conversions %d saved %d", fx.f.conversions, len(fx.saved))
	}
	c := fx.saved[0]
	wantCfg := map[string]string{cfgOrg: "example-org", cfgAppID: testAppID, cfgAppSlug: "pq-inventory-ab12cd"}
	if c.Kind != "github" || c.Name != "example-org" || fmt.Sprint(c.Config) != fmt.Sprint(wantCfg) {
		t.Errorf("saved connection: %+v", c)
	}
	// Secrets are in the secret store and only there.
	for name, want := range map[string]string{secretPrivateKey: fx.f.pem, secretWebhookSecret: testWebhookSecret, secretClientSecret: testClientSecret} {
		if got, _ := fx.sec.Get(c.ID, name); got != want {
			t.Errorf("secret %s not stored", name)
		}
	}
	everything, _ := json.Marshal(fx.saved)
	page := rec.Body.String() + fmt.Sprint(rec.Header())
	for name, s := range map[string]string{"PEM": "PRIVATE KEY", "key body": strings.Split(fx.f.pem, "\n")[1],
		"webhook secret": testWebhookSecret, "client secret": testClientSecret} {
		if strings.Contains(string(everything), s) || strings.Contains(page, s) {
			t.Errorf("%s leaked into the saved connection or the response", name)
		}
	}

	// The state works once.
	if rec := fx.get("/connect/github/callback?code=goodcode&state=" + state); rec.Code != http.StatusBadRequest {
		t.Errorf("replayed state: HTTP %d", rec.Code)
	}
	if fx.f.conversions != 1 {
		t.Errorf("replayed state reached GitHub")
	}

	// An installation on another account is refused.
	if rec := fx.get("/connect/github/installed?installation_id=888&setup_action=install&state=" + installState); rec.Code != http.StatusBadRequest {
		t.Errorf("installation on another account: HTTP %d", rec.Code)
	}
	if len(fx.saved) != 1 || len(fx.rescans) != 0 {
		t.Errorf("wrong-account installation had effects")
	}
}

func TestManifestFlowInstalled(t *testing.T) {
	fx := newFlowFixture(t)
	state, _ := fx.startFlow(t)
	rec := fx.get("/connect/github/callback?code=goodcode&state=" + state)
	loc, _ := url.Parse(rec.Header().Get("Location"))

	if rec := fx.get("/connect/github/installed?installation_id=abc&setup_action=install"); rec.Code != http.StatusBadRequest {
		t.Errorf("non-numeric installation id: HTTP %d", rec.Code)
	}
	if rec := fx.get("/connect/github/installed?setup_action=request"); rec.Code != http.StatusOK || len(fx.rescans) != 0 {
		t.Errorf("requested installation: HTTP %d", rec.Code)
	}
	rec = fx.get("/connect/github/installed?installation_id=777&setup_action=install&state=" + loc.Query().Get("state"))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
		t.Fatalf("installed: HTTP %d %s", rec.Code, rec.Body)
	}
	if len(fx.saved) != 2 || fx.saved[1].ID != fx.saved[0].ID || fx.saved[1].Config[cfgInstallationID] != "777" ||
		fx.saved[1].Config[cfgAppID] != testAppID {
		t.Errorf("saved after install: %+v", fx.saved)
	}
	if len(fx.rescans) != 1 || fx.rescans[0] != fx.saved[0].ID {
		t.Errorf("rescans = %v", fx.rescans)
	}
	// The App authenticated to confirm the installation; nothing was written.
	if fx.f.count("GET /app/installations/777") != 1 || fx.f.count("POST /app/installations") != 0 {
		t.Errorf("requests: %v", fx.f.requests)
	}
}

// GitHub may not pass state back to the setup URL: the only App waiting for
// its installation is used.
func TestManifestFlowInstalledWithoutState(t *testing.T) {
	fx := newFlowFixture(t)
	state, _ := fx.startFlow(t)
	fx.get("/connect/github/callback?code=goodcode&state=" + state)
	rec := fx.get("/connect/github/installed?installation_id=777&setup_action=install")
	if rec.Code != http.StatusSeeOther || len(fx.rescans) != 1 || fx.saved[len(fx.saved)-1].Config[cfgInstallationID] != "777" {
		t.Errorf("installed without state: HTTP %d rescans %v", rec.Code, fx.rescans)
	}
	// Nothing pending any more: a second visit changes nothing.
	rec = fx.get("/connect/github/installed?installation_id=777&setup_action=install")
	if rec.Code != http.StatusOK || len(fx.rescans) != 1 {
		t.Errorf("second visit: HTTP %d rescans %v", rec.Code, fx.rescans)
	}
}

func TestManifestFlowStateExpiresAndInputChecks(t *testing.T) {
	fx := newFlowFixture(t)
	state, _ := fx.startFlow(t)
	fx.fl.now = func() time.Time { return time.Now().Add(11 * time.Minute) }
	if rec := fx.get("/connect/github/callback?code=goodcode&state=" + state); rec.Code != http.StatusBadRequest {
		t.Errorf("expired state: HTTP %d", rec.Code)
	}
	fx.fl.now = time.Now
	if fx.f.conversions != 0 {
		t.Error("expired state reached GitHub")
	}
	for _, org := range []string{"", "a/b", "../x", "example org", "-lead", "trail-", "a--b", strings.Repeat("a", 40), `"><script>`} {
		if rec := fx.get("/connect/github/start?org=" + url.QueryEscape(org)); rec.Code != http.StatusBadRequest {
			t.Errorf("org %q: HTTP %d", org, rec.Code)
		}
	}
	// A code GitHub rejects: no connection, no secrets.
	state, _ = fx.startFlow(t)
	if rec := fx.get("/connect/github/callback?code=wrongcode&state=" + state); rec.Code != http.StatusBadGateway {
		t.Errorf("rejected code: HTTP %d", rec.Code)
	}
	state, _ = fx.startFlow(t)
	if rec := fx.get("/connect/github/callback?code=" + url.QueryEscape("../../x") + "&state=" + state); rec.Code != http.StatusBadRequest {
		t.Errorf("malformed code: HTTP %d", rec.Code)
	}
	if len(fx.saved) != 0 || len(fx.sec.m) != 0 {
		t.Errorf("failed flows had effects: %v", fx.saved)
	}
	// deploy_keys=0 leaves Administration out.
	rec := fx.get("/connect/github/start?org=example-org&deploy_keys=0")
	var m manifest
	_ = json.Unmarshal([]byte(html.UnescapeString(reManifest.FindStringSubmatch(rec.Body.String())[1])), &m)
	if _, has := m.DefaultPermissions["administration"]; has || len(m.DefaultPermissions) != 3 {
		t.Errorf("permissions without deploy keys: %v", m.DefaultPermissions)
	}
	// Only GET is routed for setup.
	rec = httptest.NewRecorder()
	fx.mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/connect/github/callback?code=goodcode&state=x", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST callback: HTTP %d", rec.Code)
	}
}

func TestManifestWebhookURL(t *testing.T) {
	for base, want := range map[string]string{
		"http://127.0.0.1:8765":         placeholderHookURL,
		"https://localhost:8765":        placeholderHookURL,
		"https://10.0.0.5":              placeholderHookURL,
		"http://pq.example.com":         placeholderHookURL,
		"https://pq.example.com/":       "https://pq.example.com/webhooks/github",
		"https://pq.example.com:8443/x": "https://pq.example.com:8443/x/webhooks/github",
	} {
		fl := newFlow(connector.Deps{BaseURL: base}, nil, nil, DefaultBaseURL, DefaultWebURL)
		m := fl.manifest("abc123", true)
		if m.HookAttributes.URL != want || m.HookAttributes.Active {
			t.Errorf("%s: hook %+v, want %s inactive", base, m.HookAttributes, want)
		}
	}
}

// --- webhooks ---

func sign(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func TestVerifySignature(t *testing.T) {
	body := []byte(`{"zen":"Keep it logically awesome."}`)
	good := sign(testWebhookSecret, body)
	cases := []struct {
		name, secret, header string
		body                 []byte
		want                 bool
	}{
		{"good", testWebhookSecret, good, body, true},
		{"wrong secret", "other", good, body, false},
		{"changed body", testWebhookSecret, good, append([]byte(" "), body...), false},
		{"missing header", testWebhookSecret, "", body, false},
		{"no prefix", testWebhookSecret, strings.TrimPrefix(good, "sha256="), body, false},
		{"sha1 header", testWebhookSecret, "sha1=" + strings.TrimPrefix(good, "sha256="), body, false},
		{"not hex", testWebhookSecret, "sha256=zz", body, false},
		{"truncated", testWebhookSecret, good[:len(good)-2], body, false},
		{"empty secret", "", sign("", body), body, false},
	}
	for _, c := range cases {
		if got := verifySignature(c.secret, c.body, c.header); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}

func TestWebhook(t *testing.T) {
	fx := newFlowFixture(t)
	state, _ := fx.startFlow(t)
	fx.get("/connect/github/callback?code=goodcode&state=" + state)
	connID := fx.saved[0].ID
	body := []byte(`{"ref":"refs/heads/main","installation":{"id":777}}`)

	post := func(event, sig string, hdr map[string]string) int {
		req := httptest.NewRequest(http.MethodPost, "/webhooks/github", bytes.NewReader(body))
		req.Header.Set("X-GitHub-Event", event)
		if sig != "" {
			req.Header.Set("X-Hub-Signature-256", sig)
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		fx.mux.ServeHTTP(rec, req)
		if strings.Contains(rec.Body.String(), testWebhookSecret) {
			t.Error("webhook response contains the secret")
		}
		return rec.Code
	}
	target := map[string]string{"X-GitHub-Hook-Installation-Target-Type": "integration", "X-GitHub-Hook-Installation-Target-ID": testAppID}

	if code := post("push", "", target); code != http.StatusUnauthorized {
		t.Errorf("missing signature: HTTP %d", code)
	}
	if code := post("push", sign("wrong-secret", body), target); code != http.StatusUnauthorized {
		t.Errorf("bad signature: HTTP %d", code)
	}
	if code := post("push", sign(testWebhookSecret, []byte("other body")), target); code != http.StatusUnauthorized {
		t.Errorf("signature over another body: HTTP %d", code)
	}
	if code := post("push", sign(testWebhookSecret, body), map[string]string{
		"X-GitHub-Hook-Installation-Target-Type": "integration", "X-GitHub-Hook-Installation-Target-ID": "999"}); code != http.StatusUnauthorized {
		t.Errorf("delivery for another App: HTTP %d", code)
	}
	if len(fx.rescans) != 0 {
		t.Fatalf("unverified deliveries triggered a rescan: %v", fx.rescans)
	}

	for _, ev := range []string{"push", "installation_repositories", "repository"} {
		if code := post(ev, sign(testWebhookSecret, body), target); code != http.StatusAccepted {
			t.Errorf("%s: HTTP %d", ev, code)
		}
	}
	if len(fx.rescans) != 3 || fx.rescans[0] != connID {
		t.Errorf("rescans = %v", fx.rescans)
	}
	// Verified but not a rescan event; and a delivery without target headers.
	if code := post("ping", sign(testWebhookSecret, body), target); code != http.StatusNoContent || len(fx.rescans) != 3 {
		t.Errorf("ping: HTTP %d rescans %d", code, len(fx.rescans))
	}
	if code := post("push", sign(testWebhookSecret, body), nil); code != http.StatusAccepted || len(fx.rescans) != 4 {
		t.Errorf("no target headers: HTTP %d rescans %d", code, len(fx.rescans))
	}
	// GET is not routed.
	if rec := fx.get("/webhooks/github"); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET webhook: HTTP %d", rec.Code)
	}
}

func TestKindRegistered(t *testing.T) {
	k, ok := connector.Lookup("github")
	if !ok || k.New == nil || k.Routes == nil || k.Guide == nil {
		t.Fatalf("kind not registered: %+v", k)
	}
	g := k.Guide()
	if g.Kind != "github" || len(g.Fields) != 2 || g.Fields[0].Name != cfgOrg || !g.Fields[0].Required ||
		g.Fields[1].Name != secretToken || !g.Fields[1].Secret || g.Fields[1].Required {
		t.Errorf("guide fields: %+v", g.Fields)
	}
	text, _ := json.Marshal(g)
	for _, want := range []string{"one click", "fallback", "read-only", "/connect/github/start", "Administration", "Members"} {
		if !strings.Contains(string(text), want) {
			t.Errorf("guide does not mention %q", want)
		}
	}
	mux := http.NewServeMux()
	k.Routes(mux, connector.Deps{BaseURL: "http://127.0.0.1:8765"}, nil, nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/connect/github/start?org=example-org", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "https://github.com/organizations/example-org/settings/apps/new?state=") {
		t.Errorf("registered start route: HTTP %d", rec.Code)
	}
}

func TestNewRecipes(t *testing.T) {
	b, err := fix.Load()
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.Load("interim-2026-12")
	if err != nil {
		t.Fatal(err)
	}
	rel := func(format, tool, mode, alg string) asset.CryptoAsset {
		return asset.CryptoAsset{Location: "github:example-org/app/release-signatures/" + format, Usage: asset.UsageCodeSigning, Algorithm: alg,
			Attributes: map[string]string{"purpose": "release-signing", "signature_format": format, "tool": tool, "mode": mode,
				"repo": "example-org/app", "release": "v1.0.0", "example_file": "app.tar.gz.sig", "files": "1"}}
	}
	user := func(alg string, bits int) asset.CryptoAsset {
		return asset.CryptoAsset{Location: "github:user/dev-one/ssh-keys/31", Usage: asset.UsageSignature, Algorithm: alg, KeyBits: bits,
			Attributes: map[string]string{"purpose": "user-ssh-key", "user": "dev-one", "org": "example-org", "system_type": "ssh"}}
	}
	cases := []struct {
		a              asset.CryptoAsset
		recipe, action string
	}{
		{user("RSA-2048", 2048), "github-user-ssh-key-replace", fix.ActionCertificates},
		{user(asset.Ed25519, 256), "github-user-ssh-key-replace", fix.ActionCertificates},
		{user(asset.ECDSAP384, 384), "github-user-ssh-key-stopgap", fix.ActionCannotFixYet},
		{rel("sigstore-bundle", "cosign", "keyless", asset.ECDSAP256), "github-release-sigstore", fix.ActionCannotFixYet},
		{rel("in-toto-provenance", "slsa-provenance", "keyless", asset.ECDSAP256), "github-release-sigstore", fix.ActionCannotFixYet},
		{rel("cosign-certificate", "cosign", "keyless", asset.ECDSAP256), "github-release-sigstore", fix.ActionCannotFixYet},
		{rel("cosign-key", "cosign", "key", asset.ECDSAP256), "github-release-cosign-key", fix.ActionCertificates},
		{rel("minisign", "minisign", "key", asset.Ed25519), "github-release-minisign", fix.ActionCannotFixYet},
		{rel("openpgp", "gpg", "key", "unknown"), "github-release-openpgp", fix.ActionCertificates},
		{rel("detached-signature", "unknown", "unknown", "unknown"), "github-release-detached-signature", fix.ActionCertificates},
	}
	for _, c := range cases {
		c.a.Source = asset.SourceGitHub
		c.a.Finalize()
		f := b.For(policy.Finding{Asset: c.a, Classification: p.Classify(c.a)})
		if f.RecipeID != c.recipe || f.Action != c.action {
			t.Errorf("%s %s: got %s/%s, want %s/%s", c.a.Location, c.a.Algorithm, f.RecipeID, f.Action, c.recipe, c.action)
		}
		if len(f.References) == 0 {
			t.Errorf("%s: no references", f.RecipeID)
		}
		for _, s := range append(f.Steps, f.Title) {
			if strings.Contains(s, "{") && strings.Contains(s, "}") {
				t.Errorf("%s: unfilled placeholder in %q", f.RecipeID, s)
			}
		}
	}
}
