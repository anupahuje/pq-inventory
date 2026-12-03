// Package repo statically scans a local directory for public-key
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
	s := &scanner{root: realRoot, ex: newExcluder(opt.Exclude), seen: map[string]int{}, now: time.Now().UTC()}
	var tooLarge []string
	var symlinks int

	err = filepath.WalkDir(realRoot, func(p string, d fs.DirEntry, werr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		rel, _ := filepath.Rel(realRoot, p)
		rel = filepath.ToSlash(rel)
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
		data, err := readFile(p)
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
	if len(tooLarge) > 0 {
		shown := tooLarge
		if len(shown) > 5 {
			shown = shown[:5]
		}
		s.notes = append(s.notes, asset.Note{Target: root, Probe: "repo",
			Detail: fmt.Sprintf("%d file(s) larger than %d MiB skipped: %s", len(tooLarge), MaxFileSize>>20, strings.Join(shown, ", "))})
	}
	if symlinks > 0 {
		s.notes = append(s.notes, asset.Note{Target: root, Probe: "repo",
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

func readFile(p string) ([]byte, error) {
	f, err := os.Open(p)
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
	root   string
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
