package packages

import (
	"net/url"
	"os"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
	"github.com/mvdmanish4/pq-inventory/internal/fix"
	"github.com/mvdmanish4/pq-inventory/internal/policy"
)

func TestTableValid(t *testing.T) {
	rows, err := Table()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) < 60 {
		t.Fatalf("table has only %d rows", len(rows))
	}
	if Checked() == "" {
		t.Error("table has no checked date")
	}
	for _, r := range rows {
		u, err := url.Parse(r.Source)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			t.Errorf("%s/%s: source %q is not an https URL", r.Ecosystem, r.Name, r.Source)
		}
		if r.Does == "" || r.Kind == "" {
			t.Errorf("%s/%s: needs does and kind", r.Ecosystem, r.Name)
		}
		if r.PQStatus != PQSupported && r.MinPQVersion != "" {
			t.Errorf("%s/%s: unconfirmed row carries a min_pq_version", r.Ecosystem, r.Name)
		}
		if r.Pairing && r.PairingCurve == "" {
			t.Errorf("%s/%s: pairing row without curve", r.Ecosystem, r.Name)
		}
	}
	// Rows the scope requires.
	for _, want := range [][2]string{
		{"runtime", "go"}, {"runtime", "node"}, {"runtime", "openjdk"}, {"system", "openssl"}, {"system", "boringssl"},
		{"system", "openssh"}, {"system", "libssh"}, {"system", "liboqs"}, {"system", "oqs-provider"}, {"system", "libsodium"},
		{"go", "golang.org/x/crypto"}, {"go", "github.com/cloudflare/circl"}, {"go", "filippo.io/age"}, {"go", "github.com/golang-jwt/jwt/v5"},
		{"go", "github.com/consensys/gnark-crypto"}, {"go", "github.com/ConsenSys/gnark-crypto"}, {"go", "github.com/supranational/blst"},
		{"go", "github.com/herumi/bls-eth-go-binary"},
		{"pypi", "cryptography"}, {"pypi", "pyOpenSSL"}, {"pypi", "pycryptodome"}, {"pypi", "liboqs-python"}, {"pypi", "PyJWT"},
		{"pypi", "jwcrypto"}, {"pypi", "paramiko"}, {"pypi", "py_ecc"},
		{"maven", "org.bouncycastle:bcprov-jdk18on"}, {"maven", "com.nimbusds:nimbus-jose-jwt"},
		{"cargo", "rustls"}, {"cargo", "aws-lc-rs"}, {"cargo", "ring"}, {"cargo", "ark-bls12-381"}, {"cargo", "blst"},
		{"npm", "jsonwebtoken"}, {"npm", "jose"}, {"npm", "node-jose"}, {"npm", "node-forge"}, {"npm", "elliptic"},
		{"npm", "@noble/curves"}, {"npm", "@noble/post-quantum"}, {"npm", "ssh2"}, {"npm", "tweetnacl"}, {"npm", "@chainsafe/bls"},
		{"docker", "node"}, {"docker", "golang"}, {"docker", "eclipse-temurin"}, {"docker", "debian"},
	} {
		if _, ok := Lookup(want[0], want[1]); !ok {
			t.Errorf("table lacks %s/%s", want[0], want[1])
		}
	}
}

func TestTableRejectsBadRows(t *testing.T) {
	base := "checked: \"2026-01-01\"\nlibraries:\n  - name: x\n    ecosystem: npm\n    kind: tls\n    does: d\n"
	for name, row := range map[string]string{
		"no source":            "    pq_status: none\n    note: n\n",
		"not a URL":            "    pq_status: none\n    note: n\n    source: the changelog\n",
		"unverified with min":  "    pq_status: unverified\n    note: n\n    min_pq_version: \"1.0\"\n    source: https://example.com/\n",
		"supported no version": "    pq_status: supported\n    pq_feature: f\n    source: https://example.com/\n",
		"bad status":           "    pq_status: maybe\n    source: https://example.com/\n",
		"none without note":    "    pq_status: none\n    source: https://example.com/\n",
		"pairing no curve":     "    pq_status: none\n    note: n\n    pairing: true\n    source: https://example.com/\n",
	} {
		if _, err := parseTable([]byte(base + row)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := parseTable([]byte(base + "    pq_status: supported\n    pq_feature: f\n    min_pq_version: \"1.2\"\n    source: https://example.com/\n")); err != nil {
		t.Errorf("good row rejected: %v", err)
	}
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		eco, a, b string
		want      int
	}{
		// semver
		{"npm", "1.2.3", "1.2.3", 0},
		{"npm", "1.2.3", "1.10.0", -1},
		{"npm", "v6.1.0", "6.0.12", 1},
		{"npm", "1.0.0-rc.1", "1.0.0", -1},
		{"npm", "1.0.0-alpha", "1.0.0-alpha.1", -1},
		{"npm", "1.0.0-alpha.1", "1.0.0-beta", -1},
		{"npm", "1.0.0-rc.2", "1.0.0-rc.10", -1},
		{"npm", "1.0.0+build.5", "1.0.0", 0},
		{"cargo", "0.23.27", "0.23.5", 1},
		{"cargo", "1.12", "1.12.0", 0},
		// Go modules and pseudo-versions
		{"go", "v0.38.0", "0.38.0", 0},
		{"go", "v0.0.0-20240112151632-abcdef123456", "v0.38.0", -1},
		{"go", "v0.38.1-0.20250601120000-abcdef123456", "v0.38.0", 1},
		{"go", "v0.38.0-0.20250401120000-abcdef123456", "v0.38.0", -1},
		{"go", "v0.0.0-20240112151632-abcdef123456", "v0.0.0-20250112151632-000000000000", -1},
		{"go", "v2.0.0+incompatible", "v2.0.0", 0},
		{"go", "1.23.4", "1.24", -1},
		{"go", "go1.24.1", "1.24", 1},
		{"go", "1.24rc1", "1.24", -1},
		// PEP 440
		{"pypi", "48.0.0", "48", 0},
		{"pypi", "47.0.0", "48.0.0", -1},
		{"pypi", "48.0.0rc1", "48.0.0", -1},
		{"pypi", "48.0.0a1", "48.0.0b1", -1},
		{"pypi", "48.0.0b2", "48.0.0rc1", -1},
		{"pypi", "48.0.0.dev1", "48.0.0a1", -1},
		{"pypi", "48.0.0.post1", "48.0.0", 1},
		{"pypi", "48.0.0-1", "48.0.0", 1},
		{"pypi", "1!1.0", "48.0.0", 1},
		{"pypi", "48.0.0+local.1", "48.0.0", 0},
		{"pypi", "48.0.0.RC1", "48.0.0c1", 0},
		{"pypi", "3.20", "4.1.0", -1},
		// Maven and RubyGems qualifiers
		{"maven", "1.79", "1.78.1", 1},
		{"maven", "1.8.0.Final", "1.8.0", 0},
		{"maven", "33.0.0-jre", "33.0.0", 0},
		{"maven", "2.0.0-SNAPSHOT", "2.0.0", -1},
		{"maven", "2.0.0-M1", "2.0.0-RC1", -1},
		{"rubygems", "2.0.0.rc1", "2.0.0", -1},
		{"composer", "v6.10.0", "6.9.0", 1},
	}
	for _, c := range cases {
		got, ok := compareVersions(c.eco, c.a, c.b)
		if !ok || got != c.want {
			t.Errorf("%s: compare(%q, %q) = %d (ok %v), want %d", c.eco, c.a, c.b, got, ok, c.want)
		}
		if back, _ := compareVersions(c.eco, c.b, c.a); back != -c.want {
			t.Errorf("%s: compare(%q, %q) is not antisymmetric", c.eco, c.b, c.a)
		}
	}
	for _, bad := range []string{"", "latest", "main", "*", "git+https://example.com/x.git", "bookworm"} {
		if _, ok := parseVersion("npm", bad); ok {
			t.Errorf("parsed %q as a version", bad)
		}
	}
}

func TestStraddles(t *testing.T) {
	for _, c := range []struct {
		v, t string
		want bool
	}{
		{"22", "22.20.0", true}, {"22.20", "22.20.0", false}, {"23", "23.0.0", false}, {"24", "24.5.0", true},
		{"1", "1.24", true}, {"1.23", "1.24", false}, {"22.11.0", "22.20.0", false}, {"24", "22.20.0", false},
	} {
		v, _ := parseVersion("npm", c.v)
		th, _ := parseVersion("npm", c.t)
		if got := v.straddles(th); got != c.want {
			t.Errorf("%s straddles %s = %v, want %v", c.v, c.t, got, c.want)
		}
	}
}

func TestParseConstraint(t *testing.T) {
	for _, c := range []struct {
		eco, in, lo, hi string
		pinned          bool
	}{
		{"npm", "^5.2.0", "5.2.0", "6", false},
		{"npm", "^0.4.0", "0.4.0", "0.5", false},
		{"npm", "~1.4.2", "1.4.2", "1.5", false},
		{"npm", "1.15.0", "1.15.0", "", true},
		{"npm", ">=20", "20", "", false},
		{"npm", ">=18 <23", "18", "23", false},
		{"npm", "6.x", "6", "7", false},
		{"npm", "^5 || ^6", "", "", false},
		{"npm", "workspace:*", "", "", false},
		{"pypi", "==41.0.7", "41.0.7", "", true},
		{"pypi", ">=42,<47", "42", "47", false},
		{"pypi", "~=3.20", "3.20", "4", false},
		{"pypi", "~=3.20.1", "3.20.1", "3.21", false},
		{"pypi", "==48.*", "48", "49", false},
		{"pypi", "", "", "", false},
	} {
		got := parseConstraint(c.eco, c.in)
		if got.lo != c.lo || got.hi != c.hi || got.pinned != c.pinned {
			t.Errorf("%s %q: got lo=%q hi=%q pinned=%v, want lo=%q hi=%q pinned=%v", c.eco, c.in, got.lo, got.hi, got.pinned, c.lo, c.hi, c.pinned)
		}
	}
}

// want is one expected asset: location -> product, version, algorithm.
type want struct{ product, version, alg string }

func TestScanFixtures(t *testing.T) {
	assets, notes := Scan(os.DirFS("testdata/repo"))
	got := map[string]asset.CryptoAsset{}
	for _, a := range assets {
		if _, dup := got[a.Location]; dup {
			t.Errorf("two assets at %s", a.Location)
		}
		got[a.Location] = a
	}
	cases := map[string]want{
		// go.mod: go directive (not the toolchain line), requirements, pseudo-version
		"goapp/go.mod:3":  {"go", "1.23.4", AlgClassicalOnly},
		"goapp/go.mod:8":  {"filippo.io/age", "1.2.1", AlgClassicalOnly},
		"goapp/go.mod:9":  {"filippo.io/edwards25519", "1.1.0", AlgClassicalOnly},
		"goapp/go.mod:10": {"github.com/cloudflare/circl", "1.6.1", AlgPQCapable},
		"goapp/go.mod:11": {"github.com/consensys/gnark-crypto", "0.14.0", AlgBLS12381},
		"goapp/go.mod:12": {"github.com/golang-jwt/jwt/v5", "5.2.1", AlgClassicalOnly},
		"goapp/go.mod:13": {"golang.org/x/crypto", "0.0.0-20240112151632-abcdef123456", AlgClassicalOnly},
		"goapp/go.mod:17": {"github.com/supranational/blst", "0.3.13", AlgBLS12381},
		// package-lock.json v3, nested and scoped packages
		"web/npm/package-lock.json:10": {"jose", "5.9.6", AlgClassicalOnly},
		"web/npm/package-lock.json:13": {"@noble/curves", "1.4.0", AlgClassicalOnly},
		"web/npm/package-lock.json:16": {"elliptic", "6.5.4", AlgClassicalOnly},
		"web/npm/package-lock.json:19": {"@noble/post-quantum", "0.4.1", AlgPQCapable},
		"web/npm/package-lock.json:22": {"@chainsafe/bls", "7.1.3", AlgBLS12381},
		// package.json beside a lockfile: only engines.node
		"web/npm/package.json:3": {"node", "20", AlgUnknown},
		// pnpm-lock.yaml: v9, v6 and v5 key styles, peer suffix
		"web/pnpm/pnpm-lock.yaml:12": {"@noble/curves", "1.8.1", AlgClassicalOnly},
		"web/pnpm/pnpm-lock.yaml:15": {"jose", "6.1.3", AlgPQCapable},
		"web/pnpm/pnpm-lock.yaml:18": {"ssh2", "1.15.0", AlgClassicalOnly},
		"web/pnpm/pnpm-lock.yaml:21": {"tweetnacl", "1.0.3", AlgClassicalOnly},
		"web/pnpm/pnpm-lock.yaml:24": {"@chainsafe/bls", "7.1.3", AlgBLS12381},
		// yarn.lock v1 and Berry
		"web/yarn1/yarn.lock:5":  {"@noble/post-quantum", "0.1.0", AlgClassicalOnly},
		"web/yarn1/yarn.lock:9":  {"elliptic", "6.6.1", AlgClassicalOnly},
		"web/yarn1/yarn.lock:13": {"jose", "4.15.9", AlgClassicalOnly},
		"web/berry/yarn.lock:5":  {"@noble/curves", "1.9.2", AlgClassicalOnly},
		"web/berry/yarn.lock:11": {"jose", "6.1.0", AlgPQCapable},
		// package.json without a lockfile: ranges and engines
		"web/nolock/package.json:3":  {"node", "22.11.0", AlgClassicalOnly},
		"web/nolock/package.json:5":  {"jose", "5.2.0", AlgClassicalOnly}, // ^5.2.0 cannot reach 6.1.0
		"web/nolock/package.json:6":  {"ssh2", "1.15.0", AlgClassicalOnly},
		"web/nolock/package.json:7":  {"@noble/post-quantum", "0.4.0", AlgPQCapable},
		"web/nolock/package.json:10": {"mcl-wasm", "1.4.0", AlgBN254},
		// requirements*.txt
		"py/requirements.txt:3":     {"cryptography", "41.0.7", AlgClassicalOnly},
		"py/requirements.txt:5":     {"PyJWT", "2.8", AlgClassicalOnly},
		"py/requirements.txt:6":     {"paramiko", "5.1.0", AlgPQCapable},
		"py/requirements.txt:7":     {"py_ecc", "7.0.1", AlgBLS12381},
		"py/requirements.txt:8":     {"pycryptodome", "3.20", AlgClassicalOnly}, // ~=3.20 stays below 4
		"py/requirements.txt:10":    {"jwcrypto", "", AlgUnknown},               // direct URL
		"py/requirements-dev.txt:1": {"cryptography", "48.0.0", AlgPQCapable},   // >=48.0.0
		"py/requirements-dev.txt:2": {"pyOpenSSL", "24.0.0", AlgClassicalOnly},
		// poetry.lock, uv.lock, Pipfile.lock
		"py/poetry/poetry.lock:4":     {"cryptography", "49.0.0", AlgPQCapable},
		"py/poetry/poetry.lock:14":    {"PyNaCl", "1.5.0", AlgUnknown},
		"py/poetry/poetry.lock:18":    {"py-ecc", "7.0.1", AlgBLS12381},
		"py/uv/uv.lock:5":             {"jwcrypto", "1.5.6", AlgClassicalOnly},
		"py/uv/uv.lock:10":            {"pycryptodome", "4.2.0", AlgPQCapable},
		"py/pipenv/Pipfile.lock:4":    {"paramiko", "3.4.0", AlgClassicalOnly},
		"py/pipenv/Pipfile.lock:5":    {"liboqs-python", "0.12.0", AlgPQCapable},
		"py/pipenv/Pipfile.lock:8":    {"pyjwt", "2.8.0", AlgClassicalOnly},
		"py/locked/uv.lock:4":         {"cryptography", "42.0.5", AlgClassicalOnly},
		"py/proj/pyproject.toml:8":    {"cryptography", "42", AlgClassicalOnly}, // >=42,<47
		"py/proj/pyproject.toml:9":    {"PyJWT", "2.8.0", AlgClassicalOnly},
		"py/proj/pyproject.toml:10":   {"paramiko", "5.1", AlgPQCapable},
		"py/proj/pyproject.toml:14":   {"py_ecc", "7", AlgBLS12381},
		"py/proj/pyproject.toml:18":   {"jwcrypto", "1.5.6", AlgUnknown}, // ^1.5.6 spans 1.5.9
		"py/proj/pyproject.toml:19":   {"pycryptodome", "4.2", AlgPQCapable},
		"py/proj/pyproject.toml:22":   {"pyopenssl", "24.0.0", AlgClassicalOnly},
		"rust/Cargo.lock:5":           {"ark-bn254", "0.4.0", AlgBN254},
		"rust/Cargo.lock:10":          {"aws-lc-rs", "1.11.1", AlgClassicalOnly},
		"rust/Cargo.lock:15":          {"ring", "0.17.8", AlgUnknown},
		"rust/Cargo.lock:22":          {"rustls", "0.23.27", AlgPQCapable},
		"rust/Cargo.lock:26":          {"rustls", "0.21.12", AlgClassicalOnly},
		"rust/Cargo.lock:30":          {"ml-kem", "0.2.1", AlgPQCapable},
		"java/maven/pom.xml:12":       {"org.bouncycastle:bcpkix-jdk18on", "1.80", AlgPQCapable},
		"java/maven/pom.xml:20":       {"org.bouncycastle:bcprov-jdk18on", "1.78.1", AlgClassicalOnly}, // ${property}
		"java/maven/pom.xml:25":       {"com.nimbusds:nimbus-jose-jwt", "9.37.3", AlgClassicalOnly},
		"java/maven/pom.xml:30":       {"io.jsonwebtoken:jjwt-api", "", AlgUnknown},
		"java/gradle/build.gradle:2":  {"org.bouncycastle:bcprov-jdk15on", "1.70", AlgClassicalOnly},
		"java/gradle/build.gradle:4":  {"com.nimbusds:nimbus-jose-jwt", "10.0.2", AlgClassicalOnly},
		"java/gradle/build.gradle:5":  {"tech.pegasys:jblst", "0.3.12", AlgBLS12381},
		"java/gradle/build.gradle:6":  {"org.bouncycastle:bcpkix-jdk18on", "", AlgUnknown}, // $variable
		"java/kts/build.gradle.kts:2": {"org.bouncycastle:bcprov-jdk18on", "1.79", AlgPQCapable},
		"ruby/Gemfile.lock:4":         {"jwt", "2.8.1", AlgUnknown},
		"ruby/Gemfile.lock:6":         {"net-ssh", "7.2.3", AlgUnknown},
		"php/composer.lock:3":         {"firebase/php-jwt", "v6.10.0", AlgUnknown},
		"php/composer.lock:7":         {"phpseclib/phpseclib", "3.0.37", AlgUnknown},
		// Dockerfile FROM lines
		"docker/Dockerfile:2":     {"go", "1.23", AlgClassicalOnly},
		"docker/Dockerfile:5":     {"node", "22", AlgUnknown}, // floating tag
		"docker/Dockerfile:6":     {"node", "24.4.1", AlgClassicalOnly},
		"docker/Dockerfile:7":     {"node", "24.11.0", AlgPQCapable},
		"docker/Dockerfile:8":     {"openjdk", "21", AlgClassicalOnly},
		"docker/Dockerfile:9":     {"openjdk", "25.0.1", AlgPQCapable},
		"docker/Dockerfile:10":    {"debian:bookworm-slim", "", AlgUnknown},
		"docker/api.Dockerfile:1": {"python:3.12-slim", "3.12", AlgUnknown},
		"docker/api.Dockerfile:2": {"go", "1.25", AlgPQCapable},
	}
	for loc, w := range cases {
		a, ok := got[loc]
		if !ok {
			t.Errorf("%s: no asset, want %s %s", loc, w.product, w.alg)
			continue
		}
		if a.Product != w.product || a.Attributes["product_version"] != w.version || a.Algorithm != w.alg {
			t.Errorf("%s: got %s %q %s, want %s %q %s", loc, a.Product, a.Attributes["product_version"], a.Algorithm, w.product, w.version, w.alg)
		}
	}
	for loc, a := range got {
		if _, ok := cases[loc]; !ok {
			t.Errorf("unexpected asset %s: %s %s", loc, a.Product, a.Algorithm)
		}
	}
	if len(notes) != 1 || !strings.Contains(notes[0].Detail, "dependency manifests") {
		t.Errorf("want one summary note, got %v", notes)
	}
}

func TestAssetContract(t *testing.T) {
	assets, _ := Scan(os.DirFS("testdata/repo"))
	for _, a := range assets {
		if a.Usage != asset.UsageLibrary || a.Source != "" {
			t.Errorf("%s: usage %q source %q", a.Location, a.Usage, a.Source)
		}
		if a.Path == "" || a.Line < 1 || !strings.HasPrefix(a.Location, a.Path+":") {
			t.Errorf("%s: path %q line %d", a.Location, a.Path, a.Line)
		}
		for _, k := range []string{"ecosystem", "kind", "system_type", "product", "table_source", "pq_support", "note"} {
			if a.Attributes[k] == "" {
				t.Errorf("%s: attribute %s missing", a.Location, k)
			}
		}
		if asset.SystemType(a) != asset.SystemLibrary {
			t.Errorf("%s: system type %s", a.Location, asset.SystemType(a))
		}
		if !strings.Contains(a.Evidence.Observed, "https://") {
			t.Errorf("%s: evidence does not cite the table source: %q", a.Location, a.Evidence.Observed)
		}
		switch a.Algorithm {
		case AlgUnknown:
			if a.Confidence != asset.ConfidenceLow {
				t.Errorf("%s: unknown must have low confidence, got %s", a.Location, a.Confidence)
			}
			if a.Attributes["min_pq_version"] != "" && a.Attributes["pq_support"] != "from-version" {
				t.Errorf("%s: unconfirmed row carries a min version", a.Location)
			}
		case AlgClassicalOnly, AlgPQCapable, AlgBLS12381, AlgBN254:
			if a.Confidence == asset.ConfidenceLow {
				t.Errorf("%s: %s with low confidence", a.Location, a.Algorithm)
			}
		default:
			t.Errorf("%s: unexpected algorithm %q", a.Location, a.Algorithm)
		}
		if (a.Algorithm == AlgBLS12381 || a.Algorithm == AlgBN254) && asset.Family(a.Algorithm) != "pairing" {
			t.Errorf("%s: %s is not in the pairing family", a.Location, a.Algorithm)
		}
	}
	byLoc := map[string]asset.CryptoAsset{}
	for _, a := range assets {
		byLoc[a.Location] = a
	}
	g := byLoc["goapp/go.mod:3"]
	if g.Attributes["toolchain"] != "1.24.1" || g.Attributes["go_directive"] != "1.23.4" || g.Attributes["min_pq_version"] != "1.24" {
		t.Errorf("go directive attributes: %v", g.Attributes)
	}
	if len(g.Tags) != 1 || g.Tags[0] != asset.TagWidelyDependedOn || !strings.HasPrefix(g.TagSources[asset.TagWidelyDependedOn], "inferred") {
		t.Errorf("classical runtime should carry an inferred widely-depended-on tag: %v %v", g.Tags, g.TagSources)
	}
	if d := byLoc["docker/Dockerfile:8"]; d.Attributes["image"] != "registry.example/mirror/eclipse-temurin:21-jre" || d.Attributes["ecosystem"] != "docker" {
		t.Errorf("docker attributes: %v", d.Attributes)
	}
	if c := byLoc["py/proj/pyproject.toml:8"]; c.Attributes["version_constraint"] != ">=42,<47" || c.Confidence != asset.ConfidenceMedium {
		t.Errorf("range attributes: %v %s", c.Attributes, c.Confidence)
	}
	if n := byLoc["web/npm/package-lock.json:13"]; n.Attributes["pairing_export"] == "" {
		t.Errorf("@noble/curves should note its pairing export: %v", n.Attributes)
	}
}

func TestScanSkipsDirsAndBadFiles(t *testing.T) {
	lock := `{"lockfileVersion":3,"packages":{"node_modules/elliptic":{"version":"6.5.4"}}}`
	fsys := fstest.MapFS{
		"package-lock.json":                  {Data: []byte(lock)},
		"node_modules/x/package-lock.json":   {Data: []byte(lock)},
		"vendor/y/go.mod":                    {Data: []byte("module example.com/y\n\ngo 1.20\n")},
		".git/go.mod":                        {Data: []byte("module example.com/y\n\ngo 1.20\n")},
		"dist/requirements.txt":              {Data: []byte("cryptography==3.0\n")},
		"build/Cargo.lock":                   {Data: []byte("[[package]]\nname = \"ring\"\nversion = \"0.16.0\"\n")},
		".venv/lib/requirements.txt":         {Data: []byte("cryptography==3.0\n")},
		"services/api/requirements/prod.txt": {Data: []byte("cryptography==3.0\n")},
		"broken/composer.lock":               {Data: []byte("{not json")},
		"broken/pom.xml":                     {Data: []byte("<project><dependencies><dependency><groupId>org.bouncycastle</groupId>")},
		"notes.txt":                          {Data: []byte("cryptography==3.0\n")},
	}
	assets, notes := Scan(fsys)
	var locs []string
	for _, a := range assets {
		locs = append(locs, a.Location)
	}
	if strings.Join(locs, " ") != "package-lock.json:1 services/api/requirements/prod.txt:1" {
		t.Errorf("got assets at %v", locs)
	}
	var broken int
	for _, n := range notes {
		if strings.HasPrefix(n.Target, "broken/") && strings.Contains(n.Detail, "not parsed") {
			broken++
		}
	}
	if broken != 2 {
		t.Errorf("want 2 parse notes, got %v", notes)
	}
	if as, ns := Scan(fstest.MapFS{}); len(as) != 0 || len(ns) != 0 {
		t.Errorf("empty tree: %v %v", as, ns)
	}
}

func TestPackageLockV1(t *testing.T) {
	deps, err := parsePackageLock(`{"lockfileVersion":1,"dependencies":{"jose":{"version":"4.15.9"},"a":{"version":"1.0.0","dependencies":{"elliptic":{"version":"6.5.4"}}}}}`)
	if err != nil || len(deps) != 3 {
		t.Fatalf("got %v %v", deps, err)
	}
}

func TestNodeClassicalRange(t *testing.T) {
	for v, want := range map[string]string{
		"20.11.0": AlgClassicalOnly, "22.19.0": AlgClassicalOnly, "22.20.0": AlgPQCapable, "22": AlgUnknown,
		"23.11.0": AlgClassicalOnly, "23": AlgClassicalOnly, "24.4.1": AlgClassicalOnly, "24": AlgUnknown,
		"24.5.0": AlgPQCapable, "26.1.0": AlgPQCapable, "lts": AlgUnknown,
	} {
		lib, _ := Lookup("runtime", "node")
		if got, _ := verdictFor(lib, dep{version: v, locked: true}); got != want {
			t.Errorf("node %s: got %s, want %s", v, got, want)
		}
	}
	lib, _ := Lookup("runtime", "node")
	for raw, want := range map[string]string{">=20": AlgUnknown, ">=22.20.0": AlgUnknown, ">=24.5.0": AlgPQCapable, "^20.0.0": AlgClassicalOnly, "<22": AlgClassicalOnly} {
		c := parseConstraint("npm", raw)
		if got, _ := verdictFor(lib, dep{version: c.lo, want: &c}); got != want {
			t.Errorf("engines.node %q: got %s, want %s", raw, got, want)
		}
	}
}

// classification of the algorithm names under the three built-in profiles.
func TestPolicyClassification(t *testing.T) {
	type exp struct {
		status policy.Status
		rule   string
	}
	table := map[string]map[string]exp{
		"interim-2026-12": {
			AlgClassicalOnly: {policy.StatusStopgap, "library-classical-only"},
			AlgPQCapable:     {policy.StatusPQReady, "library-pq-capable"},
			AlgUnknown:       {policy.StatusUnknown, "library-pq-unknown"},
			AlgBLS12381:      {policy.StatusAtRisk, "pairing-based"},
			AlgBN254:         {policy.StatusAtRisk, "pairing-based"},
		},
		"cnsa-2.0": {
			AlgClassicalOnly: {policy.StatusStopgap, "library-classical-only"},
			AlgPQCapable:     {policy.StatusStopgap, "library-pq-capable"},
			AlgUnknown:       {policy.StatusUnknown, "library-pq-unknown"},
			AlgBLS12381:      {policy.StatusAtRisk, "not-cnsa"},
			AlgBN254:         {policy.StatusAtRisk, "not-cnsa"},
		},
		"nist-ir-8547": {
			AlgClassicalOnly: {policy.StatusStopgap, "library-classical-only"},
			AlgPQCapable:     {policy.StatusPQReady, "library-pq-capable"},
			AlgUnknown:       {policy.StatusUnknown, "library-pq-unknown"},
			AlgBLS12381:      {policy.StatusAtRisk, "non-nist-curves"},
			AlgBN254:         {policy.StatusAtRisk, "non-nist-curves"},
		},
	}
	for name, algs := range table {
		p, err := policy.Load(name)
		if err != nil {
			t.Fatal(err)
		}
		for alg, want := range algs {
			c := p.Classify(asset.CryptoAsset{Source: asset.SourceRepo, Location: "go.mod:1", Usage: asset.UsageLibrary, Algorithm: alg})
			if c.Status != want.status || c.RuleID != want.rule {
				t.Errorf("%s %s: got %s by %s, want %s by %s", name, alg, c.Status, c.RuleID, want.status, want.rule)
			}
			if c.Source == "" {
				t.Errorf("%s %s: no source", name, alg)
			}
			if strings.HasPrefix(c.RuleID, "library-") {
				// No published guidance gives a library version a status.
				if c.Basis != policy.BasisInference || c.Note == "" || !strings.Contains(c.Source, "https://") {
					t.Errorf("%s %s: library rules must be inference with a note and a cited source: %+v", name, alg, c)
				}
			}
		}
		// The library names must not change how real algorithms classify.
		for _, r := range p.Rules {
			if strings.HasPrefix(r.ID, "library-") && (len(r.Match.Family) > 0 || len(r.Match.Algorithm) != 1) {
				t.Errorf("%s/%s must match exactly one algorithm name", name, r.ID)
			}
		}
	}
}

func TestRecipes(t *testing.T) {
	book, err := fix.Load()
	if err != nil {
		t.Fatal(err)
	}
	assets, _ := Scan(os.DirFS("testdata/repo"))
	byLoc := map[string]asset.CryptoAsset{}
	for _, a := range assets {
		byLoc[a.Location] = a
	}
	cases := []struct {
		profile, loc, recipe, action string
		contains                     string
	}{
		{"interim-2026-12", "py/requirements.txt:3", "packages-upgrade-to-version", fix.ActionUpgrade,
			"Upgrade cryptography from 41.0.7 to 48.0.0 or later; then enable ML-KEM key encapsulation and ML-DSA signing"},
		{"interim-2026-12", "web/npm/package-lock.json:10", "packages-upgrade-to-version", fix.ActionUpgrade, "Upgrade jose from 5.9.6 to 6.1.0 or later"},
		{"interim-2026-12", "goapp/go.mod:3", "packages-runtime-upgrade", fix.ActionUpgrade, "Upgrade go from 1.23.4 to 1.24 or later"},
		{"interim-2026-12", "docker/Dockerfile:6", "packages-runtime-upgrade", fix.ActionUpgrade, "Upgrade node from 24.4.1 to 22.20.0 or later"},
		{"interim-2026-12", "docker/Dockerfile:8", "packages-runtime-upgrade", fix.ActionUpgrade, "Upgrade openjdk from 21 to 24 or later"},
		{"interim-2026-12", "goapp/go.mod:17", "packages-pairing-library", fix.ActionCannotFixYet, "no post-quantum pairing"},
		{"cnsa-2.0", "rust/Cargo.lock:5", "packages-pairing-library", fix.ActionCannotFixYet, "BN254"},
		{"nist-ir-8547", "py/poetry/poetry.lock:18", "packages-pairing-library", fix.ActionCannotFixYet, "py-ecc"},
		{"interim-2026-12", "goapp/go.mod:12", "packages-no-pq-release", fix.ActionCannotFixYet, "No version of github.com/golang-jwt/jwt/v5"},
		{"interim-2026-12", "rust/Cargo.lock:15", "packages-support-unconfirmed", fix.ActionUpgrade, "ring"},
		{"interim-2026-12", "docker/Dockerfile:10", "packages-support-unconfirmed", fix.ActionUpgrade, "debian:bookworm-slim"},
		{"interim-2026-12", "docker/Dockerfile:5", "packages-version-unknown", fix.ActionUpgrade, "post-quantum needs 22.20.0 or later"},
		{"nist-ir-8547", "py/proj/pyproject.toml:18", "packages-version-unknown", fix.ActionUpgrade, "jwcrypto"},
		{"cnsa-2.0", "rust/Cargo.lock:22", "packages-pq-capable", fix.ActionNone, "rustls 0.23.27 can do post-quantum"},
	}
	for _, src := range []asset.Source{asset.SourceRepo, asset.SourceGitHub} {
		for _, c := range cases {
			a, ok := byLoc[c.loc]
			if !ok {
				t.Fatalf("no asset at %s", c.loc)
			}
			a.Source = src
			a.Finalize()
			p, err := policy.Load(c.profile)
			if err != nil {
				t.Fatal(err)
			}
			f := book.For(policy.Finding{Asset: a, Classification: p.Classify(a)})
			text := f.Title + "\n" + strings.Join(f.Steps, "\n")
			if f.RecipeID != c.recipe || f.Action != c.action {
				t.Errorf("%s %s (%s): got %s/%s, want %s/%s", c.profile, c.loc, src, f.RecipeID, f.Action, c.recipe, c.action)
			}
			if !strings.Contains(text, c.contains) {
				t.Errorf("%s %s: fix text lacks %q:\n%s", c.profile, c.loc, c.contains, text)
			}
			if strings.Contains(text, "{") || strings.Contains(text, "(not observed)") {
				t.Errorf("%s %s: unfilled placeholder:\n%s", c.profile, c.loc, text)
			}
			if len(f.References) == 0 {
				t.Errorf("%s: recipe %s has no references", c.loc, f.RecipeID)
			}
		}
	}
	// Every packages recipe is limited to library findings and has references.
	var mine int
	for _, r := range book.Recipes {
		if !strings.HasPrefix(r.ID, "packages-") {
			continue
		}
		mine++
		if len(r.References) == 0 {
			t.Errorf("%s: no references", r.ID)
		}
		other := policy.Finding{Asset: asset.CryptoAsset{Source: asset.SourceRepo, Location: "a.go:1", Usage: asset.UsageSignature, Algorithm: AlgBLS12381,
			Attributes: map[string]string{"kind": "runtime", "min_pq_version": "1", "pq_support": "none"}}}
		if f := book.For(other); strings.HasPrefix(f.RecipeID, "packages-") {
			t.Errorf("%s takes a finding that is not a library", f.RecipeID)
		}
	}
	if mine != 7 {
		t.Errorf("want 7 packages recipes, got %d", mine)
	}
}
