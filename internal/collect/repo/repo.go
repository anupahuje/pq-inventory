// Package repo statically scans a local directory, or a repository tree held
// in an fs.FS (ScanFS), for public-key
// cryptography: crypto API calls and JWT alg settings in Go, Python and
// JavaScript/TypeScript, committed key material (PEM, OpenSSH, JWK), and
// runtime settings in manifests (go.mod) that disable post-quantum key
// exchange.
//
// The scan is read-only and offline. Private keys are reported by type, size
// and public fingerprint only: no key bytes, PEM text or source snippet is
// ever copied into an asset or a note.
package repo

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

// MaxFileSize is the largest file scanned. Larger files are skipped with a
// note.
const MaxFileSize = 2 << 20

// Options configures a scan.
type Options struct {
	// Exclude holds glob patterns relative to the root, with forward slashes.
	// "**" matches any number of path segments, e.g. "**/testdata/**",
	// "vendor/**", "**/node_modules/**". A pattern without a slash also
	// matches a file or directory name anywhere ("*.min.js").
	Exclude []string
}

// testDirs mark paths whose findings are likely fixtures or examples.
var testDirs = map[string]bool{
	"test": true, "tests": true, "__tests__": true, "spec": true, "specs": true,
	"fixture": true, "fixtures": true, "testdata": true, "example": true,
	"examples": true, "doc": true, "docs": true, "harness": true, "e2e": true, "mocks": true,
}

// DefaultExcludes skips dependency and build output directories. Callers
// that have no exclude list of their own (the GitHub connector) use it.
var DefaultExcludes = []string{"**/node_modules/**", "**/vendor/**", "**/.venv/**", "**/venv/**", "**/dist/**",
	"**/build/**", "**/.next/**", "**/site-packages/**", "**/target/**", "**/third_party/**", "*.min.js"}

// PathFilter returns a function that reports whether a slash-separated,
// root-relative file path is excluded by patterns (the file itself or any
// directory above it), using the same rules as Options.Exclude. Callers use
// it to drop files before they build an fs.FS for ScanFS.
func PathFilter(patterns []string) func(rel string) bool {
	ex := newExcluder(patterns)
	dirs := map[string]bool{}
	return func(rel string) bool {
		segs := strings.Split(rel, "/")
		for i := 1; i < len(segs); i++ {
			if segs[i-1] == ".git" {
				return true
			}
			d := strings.Join(segs[:i], "/")
			skip, known := dirs[d]
			if !known {
				skip = ex.dir(d)
				dirs[d] = skip
			}
			if skip {
				return true
			}
		}
		return ex.file(rel)
	}
}

// Scan walks root and returns the assets and notes it found. It never
// follows symlinks and never writes to the scanned tree.
func Scan(ctx context.Context, root string, opt Options) ([]asset.CryptoAsset, []asset.Note, error) {
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, nil, fmt.Errorf("repo: %w", err)
	}
	st, err := os.Stat(realRoot)
	if err != nil {
		return nil, nil, fmt.Errorf("repo: %w", err)
	}
	if !st.IsDir() {
		return nil, nil, fmt.Errorf("repo: %s is not a directory", root)
	}
	return scanFS(ctx, os.DirFS(realRoot), root, "", opt)
}

// ScanFS scans a repository tree held in fsys (for example a default-branch
// archive read into memory) the same way Scan scans a directory. prefix
// names the repository ("owner/repo"): each asset's Location becomes
// "<prefix>/<path>:<line>", Path stays relative to the root of fsys, and the
// attribute "repo" is set to prefix. Note targets get the same prefix. An
// empty prefix gives exactly what Scan gives.
func ScanFS(ctx context.Context, fsys fs.FS, prefix string, opt Options) ([]asset.CryptoAsset, []asset.Note, error) {
	prefix = strings.Trim(prefix, "/")
	label := prefix
	if label == "" {
		label = "."
	}
	return scanFS(ctx, fsys, label, prefix, opt)
}

// scanFS is the shared walk. label names the tree in summary notes.
func scanFS(ctx context.Context, fsys fs.FS, label, prefix string, opt Options) ([]asset.CryptoAsset, []asset.Note, error) {
	s := &scanner{prefix: prefix, ex: newExcluder(opt.Exclude), seen: map[string]int{}, now: time.Now().UTC()}
	var tooLarge []string
	var symlinks int

	err := fs.WalkDir(fsys, ".", func(rel string, d fs.DirEntry, werr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if werr != nil {
			if rel != "." {
				s.notes = append(s.notes, asset.Note{Target: rel, Probe: "repo", Detail: "not readable, skipped"})
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			return werr
		}
		if rel == "." {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			// Symlinks are never followed: their targets may be outside the
			// root, and targets inside it are scanned at their real path.
			symlinks++
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" || s.ex.dir(rel) {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || s.ex.file(rel) {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		if info.Size() > MaxFileSize {
			tooLarge = append(tooLarge, rel)
			return nil
		}
		data, err := readFile(fsys, rel)
		if err != nil {
			s.notes = append(s.notes, asset.Note{Target: rel, Probe: "repo", Detail: "not readable, skipped"})
			return nil
		}
		if isBinary(data) {
			return nil
		}
		s.scanFile(rel, data)
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	if prefix != "" {
		for i := range s.notes {
			s.notes[i].Target = prefix + "/" + s.notes[i].Target
		}
	}
	if len(tooLarge) > 0 {
		shown := tooLarge
		if len(shown) > 5 {
			shown = shown[:5]
		}
		s.notes = append(s.notes, asset.Note{Target: label, Probe: "repo",
			Detail: fmt.Sprintf("%d file(s) larger than %d MiB skipped: %s", len(tooLarge), MaxFileSize>>20, strings.Join(shown, ", "))})
	}
	if symlinks > 0 {
		s.notes = append(s.notes, asset.Note{Target: label, Probe: "repo",
			Detail: fmt.Sprintf("%d symlink(s) not followed", symlinks)})
	}
	s.prune()
	sort.SliceStable(s.assets, func(i, j int) bool {
		a, b := s.assets[i], s.assets[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Algorithm < b.Algorithm
	})
	return s.assets, s.notes, nil
}

func readFile(fsys fs.FS, rel string) ([]byte, error) {
	f, err := fsys.Open(rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, MaxFileSize+1))
}

func isBinary(data []byte) bool {
	head := data
	if len(head) > 8000 {
		head = head[:8000]
	}
	return bytes.IndexByte(head, 0) >= 0
}

type scanner struct {
	prefix string // "owner/repo" for ScanFS, empty for a local directory
	ex     *excluder
	assets []asset.CryptoAsset
	notes  []asset.Note
	seen   map[string]int // dedup key -> index in assets
	now    time.Time
}

func (s *scanner) scanFile(rel string, data []byte) {
	base := path.Base(rel)
	ext := strings.ToLower(path.Ext(base))
	text := string(data)

	if strings.Contains(text, "-----BEGIN ") {
		s.scanPEM(rel, text)
	}
	if strings.Contains(text, " AAAA") {
		s.scanSSHPublic(rel, text)
	}
	if (ext == ".json" || ext == ".jwk" || ext == ".jwks") && strings.Contains(text, `"kty"`) {
		s.scanJWK(rel, data)
	}
	if l, ok := langByExt[ext]; ok {
		s.scanCode(rel, l, text)
	}
	switch {
	case base == "go.mod":
		s.scanGoMod(rel, text)
	case base == "package.json":
		s.notePackageJSON(rel, data)
	case base == "pyproject.toml" || (strings.HasPrefix(base, "requirements") && ext == ".txt"):
		s.notePythonPins(rel, text)
	}
}

// emit finalizes an asset and records it, keeping one asset per (file, line,
// algorithm, usage). The first one wins: key material is scanned before code.
func (s *scanner) emit(a asset.CryptoAsset) {
	a.Source = asset.SourceRepo
	a.Exposure = asset.ExposureUnknown
	a.Location = fmt.Sprintf("%s:%d", a.Path, a.Line)
	a.Evidence.ObservedAt = s.now
	if a.Attributes == nil {
		a.Attributes = map[string]string{}
	}
	if s.prefix != "" {
		a.Location = s.prefix + "/" + a.Location
		a.Attributes["repo"] = s.prefix
	}
	if inTestPath(a.Path) {
		a.Confidence = asset.ConfidenceLow
		a.Attributes["in_test_path"] = "true"
	}
	if len(a.Attributes) == 0 {
		a.Attributes = nil
	}
	a.Finalize()
	key := a.Location + "\x00" + a.Algorithm + "\x00" + string(a.Usage)
	if _, dup := s.seen[key]; dup {
		return
	}
	s.seen[key] = len(s.assets)
	s.assets = append(s.assets, a)
}

// prune drops a size-less or curve-less asset ("RSA", "ECDSA-unknown") when
// the same line has a sized asset of the same family and usage, e.g. a
// generic paramiko.RSAKey match next to RSAKey.generate(bits=3072).
func (s *scanner) prune() {
	type k struct {
		loc, fam string
		usage    asset.Usage
	}
	sized := map[k]bool{}
	for _, a := range s.assets {
		if !vague(a.Algorithm) {
			sized[k{a.Location, asset.Family(a.Algorithm), a.Usage}] = true
		}
	}
	out := s.assets[:0]
	for _, a := range s.assets {
		if vague(a.Algorithm) && sized[k{a.Location, asset.Family(a.Algorithm), a.Usage}] {
			continue
		}
		out = append(out, a)
	}
	s.assets = out
}

func vague(alg string) bool {
	return alg == "RSA" || alg == "DSA" || alg == "DH" || strings.HasSuffix(alg, "-unknown")
}

func inTestPath(rel string) bool {
	parts := strings.Split(rel, "/")
	for _, p := range parts[:len(parts)-1] {
		if testDirs[strings.ToLower(p)] {
			return true
		}
	}
	name := strings.ToLower(parts[len(parts)-1])
	if !codeExts[path.Ext(name)] {
		return false
	}
	return strings.HasSuffix(name, "_test.go") || strings.HasPrefix(name, "test_") ||
		strings.HasSuffix(name, "_test.py") || strings.Contains(name, ".test.") || strings.Contains(name, ".spec.")
}

// lineAt returns the 1-based line number of byte offset off.
func lineAt(text string, off int) int {
	return strings.Count(text[:off], "\n") + 1
}

// MarkTestPath lowers confidence and sets in_test_path for an asset found
// under a test, fixture, example or docs directory. Other collectors that
// read files (the package scanner) use it so fixtures read the same way.
func MarkTestPath(a *asset.CryptoAsset) {
	if a.Path == "" || !inTestPath(a.Path) {
		return
	}
	a.Confidence = asset.ConfidenceLow
	if a.Attributes == nil {
		a.Attributes = map[string]string{}
	}
	a.Attributes["in_test_path"] = "true"
}
