package github

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
	reposcan "github.com/mvdmanish4/pq-inventory/internal/collect/repo"
	"github.com/mvdmanish4/pq-inventory/internal/packages"
)

// Limits for reading one repository's default-branch archive into memory.
// They are variables so tests can lower them.
var (
	maxArchiveBytes  int64 = 200 << 20 // compressed bytes read per repository
	maxExpandedBytes int64 = 4 << 30   // decompressed bytes read per repository
	maxTreeBytes     int64 = 256 << 20 // file bytes kept in memory per repository
	maxTreeFiles           = 100000
)

const archiveTimeout = 10 * time.Minute

// scanPackages is the dependency-manifest scanner. Tests replace it.
var scanPackages = packages.Scan

// memFS is a read-only in-memory file tree. Nothing is written to disk.
type memFS struct {
	files map[string][]byte
	dirs  map[string]map[string]bool // directory -> names directly in it
}

func newMemFS() *memFS {
	return &memFS{files: map[string][]byte{}, dirs: map[string]map[string]bool{".": {}}}
}

// add stores a file. It reports false when the name is not a clean relative
// path or collides with an existing directory or file.
func (m *memFS) add(name string, data []byte) bool {
	if !fs.ValidPath(name) || name == "." {
		return false
	}
	if _, isDir := m.dirs[name]; isDir {
		return false
	}
	if _, dup := m.files[name]; dup {
		return false
	}
	for d := path.Dir(name); d != "."; d = path.Dir(d) {
		if _, isFile := m.files[d]; isFile {
			return false
		}
	}
	m.files[name] = data
	child := name
	for {
		parent := path.Dir(child)
		if m.dirs[parent] == nil {
			m.dirs[parent] = map[string]bool{}
		}
		m.dirs[parent][path.Base(child)] = true
		if parent == "." {
			return true
		}
		child = parent
	}
}

type memInfo struct {
	name string
	size int64
	dir  bool
}

func (i memInfo) Name() string { return i.name }
func (i memInfo) Size() int64  { return i.size }
func (i memInfo) Mode() fs.FileMode {
	if i.dir {
		return fs.ModeDir | 0o555
	}
	return 0o444
}
func (i memInfo) ModTime() time.Time         { return time.Time{} }
func (i memInfo) IsDir() bool                { return i.dir }
func (i memInfo) Sys() any                   { return nil }
func (i memInfo) Type() fs.FileMode          { return i.Mode().Type() }
func (i memInfo) Info() (fs.FileInfo, error) { return i, nil }

type memFile struct {
	*bytes.Reader
	info memInfo
}

func (f *memFile) Stat() (fs.FileInfo, error) { return f.info, nil }
func (f *memFile) Close() error               { return nil }

type memDir struct {
	info    memInfo
	entries []fs.DirEntry
	off     int
}

func (d *memDir) Stat() (fs.FileInfo, error) { return d.info, nil }
func (d *memDir) Close() error               { return nil }
func (d *memDir) Read([]byte) (int, error) {
	return 0, &fs.PathError{Op: "read", Path: d.info.name, Err: errors.New("is a directory")}
}

func (d *memDir) ReadDir(n int) ([]fs.DirEntry, error) {
	rest := d.entries[d.off:]
	if n <= 0 {
		d.off = len(d.entries)
		return rest, nil
	}
	if len(rest) == 0 {
		return nil, io.EOF
	}
	if n > len(rest) {
		n = len(rest)
	}
	d.off += n
	return rest[:n], nil
}

func (m *memFS) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	if data, ok := m.files[name]; ok {
		return &memFile{Reader: bytes.NewReader(data), info: memInfo{name: path.Base(name), size: int64(len(data))}}, nil
	}
	children, ok := m.dirs[name]
	if !ok {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	names := make([]string, 0, len(children))
	for c := range children {
		names = append(names, c)
	}
	sort.Strings(names)
	d := &memDir{info: memInfo{name: path.Base(name), dir: true}}
	for _, c := range names {
		full := path.Join(name, c)
		if data, isFile := m.files[full]; isFile {
			d.entries = append(d.entries, memInfo{name: c, size: int64(len(data))})
		} else {
			d.entries = append(d.entries, memInfo{name: c, dir: true})
		}
	}
	return d, nil
}

// ReadFile implements fs.ReadFileFS. The returned slice is a copy.
func (m *memFS) ReadFile(name string) ([]byte, error) {
	data, ok := m.files[name]
	if !ok {
		return nil, &fs.PathError{Op: "read", Path: name, Err: fs.ErrNotExist}
	}
	return bytes.Clone(data), nil
}

// archiveStats says what reading an archive kept and skipped.
type archiveStats struct {
	files     int
	bytes     int64
	oversize  int    // files over the per-file limit
	binary    int    // files that look binary
	truncated string // why reading stopped early, empty when it did not
}

// errArchiveLimit ends reading when a size limit is reached.
var errArchiveLimit = errors.New("archive limit reached")

type cappedReader struct {
	r    io.Reader
	left int64
}

func (c *cappedReader) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, errArchiveLimit
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	return n, err
}

// readArchive reads a gzip-compressed tar stream (GitHub's tarball format:
// one top-level directory "<owner>-<repo>-<sha>/") into memory. Only regular
// text files that skip does not exclude and that fit the limits are kept;
// symlinks, devices and anything with an unsafe name are dropped. Reaching a
// limit is not an error: the tree read so far is returned with
// stats.truncated set.
func readArchive(body io.Reader, skip func(rel string) bool) (*memFS, archiveStats, error) {
	tree := newMemFS()
	var st archiveStats
	compressed := &cappedReader{r: body, left: maxArchiveBytes}
	gz, err := gzip.NewReader(compressed)
	if err != nil {
		if errors.Is(err, errArchiveLimit) {
			st.truncated = fmt.Sprintf("the archive is larger than %d MB compressed", maxArchiveBytes>>20)
			return tree, st, nil
		}
		return nil, st, errors.New("archive is not gzip")
	}
	defer gz.Close()
	expanded := &cappedReader{r: gz, left: maxExpandedBytes}
	tr := tar.NewReader(expanded)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return tree, st, nil
		}
		if err != nil {
			if errors.Is(err, errArchiveLimit) {
				if compressed.left <= 0 {
					st.truncated = fmt.Sprintf("the archive is larger than %d MB compressed", maxArchiveBytes>>20)
				} else {
					st.truncated = fmt.Sprintf("the archive expands to more than %d MB", maxExpandedBytes>>20)
				}
				return tree, st, nil
			}
			if st.files > 0 {
				st.truncated = "the archive stream ended early"
				return tree, st, nil
			}
			return nil, st, errors.New("archive is not a readable tar stream")
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		// Drop the top-level directory GitHub adds.
		_, rel, ok := strings.Cut(strings.TrimPrefix(hdr.Name, "./"), "/")
		if !ok || rel == "" || !fs.ValidPath(rel) || strings.ContainsRune(rel, '\\') {
			continue
		}
		if skip != nil && skip(rel) {
			continue
		}
		if hdr.Size > reposcan.MaxFileSize {
			st.oversize++
			continue
		}
		if st.files >= maxTreeFiles {
			st.truncated = fmt.Sprintf("the repository has more than %d files to scan", maxTreeFiles)
			return tree, st, nil
		}
		if st.bytes+hdr.Size > maxTreeBytes {
			st.truncated = fmt.Sprintf("the repository has more than %d MB of text to scan", maxTreeBytes>>20)
			return tree, st, nil
		}
		data, err := io.ReadAll(io.LimitReader(tr, reposcan.MaxFileSize+1))
		if err != nil {
			if errors.Is(err, errArchiveLimit) {
				st.truncated = fmt.Sprintf("the archive is larger than %d MB compressed", maxArchiveBytes>>20)
			} else {
				st.truncated = "the archive stream ended early"
			}
			return tree, st, nil
		}
		if int64(len(data)) > reposcan.MaxFileSize {
			st.oversize++
			continue
		}
		head := data
		if len(head) > 8000 {
			head = head[:8000]
		}
		if bytes.IndexByte(head, 0) >= 0 {
			st.binary++
			continue
		}
		if tree.add(rel, data) {
			st.files++
			st.bytes += int64(len(data))
		}
	}
}

// errNoArchive means GitHub has no archive to give: an empty repository, or
// the credential cannot read contents.
var errNoArchive = errors.New("no archive")

// archive downloads the default-branch tarball of r and reads it into
// memory. GitHub answers GET /repos/{owner}/{repo}/tarball/{ref} with a 302
// to a short-lived download URL on another host. The redirect is followed by
// hand so that the credential is only ever sent to the API host, and the
// download URL (which carries a temporary token for private repositories) is
// never put in an error or a note.
func (c *client) archive(ctx context.Context, r repo, skip func(string) bool) (*memFS, archiveStats, error) {
	ctx, cancel := context.WithTimeout(ctx, archiveTimeout)
	defer cancel()
	p := "/repos/" + esc(r.owner()) + "/" + esc(r.Name) + "/tarball"
	if r.DefaultBranch != "" {
		p += "/" + escPath(r.DefaultBranch)
	}
	full := c.url(p, nil)
	req, err := c.newRequest(ctx, http.MethodGet, full)
	if err != nil {
		return nil, archiveStats{}, err
	}
	// No client timeout (the context bounds the download) and no automatic
	// redirects.
	hc := &http.Client{Transport: c.http.Transport, Jar: c.http.Jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, archiveStats{}, c.transportErr("request archive", err)
	}
	defer resp.Body.Close()
	for hops := 0; resp.StatusCode >= 300 && resp.StatusCode <= 399; hops++ {
		loc, perr := url.Parse(resp.Header.Get("Location"))
		if perr != nil || resp.Header.Get("Location") == "" || hops >= 3 {
			return nil, archiveStats{}, errors.New("archive redirect could not be followed")
		}
		loc = resp.Request.URL.ResolveReference(loc)
		sameHost := loc.Scheme == c.base.Scheme && loc.Host == c.base.Host
		if loc.Scheme != "https" && !sameHost {
			return nil, archiveStats{}, errors.New("archive redirect is not HTTPS, not followed")
		}
		var next *http.Request
		if c.sameOrigin(loc) {
			next, err = c.newRequest(ctx, http.MethodGet, loc)
		} else {
			// Another host (codeload.github.com): no Authorization header.
			next, err = http.NewRequestWithContext(ctx, http.MethodGet, loc.String(), nil)
			if err == nil {
				next.Header.Set("User-Agent", "pq-inventory")
			}
		}
		if err != nil {
			return nil, archiveStats{}, errors.New("archive redirect could not be followed")
		}
		resp.Body.Close()
		resp, err = hc.Do(next)
		if err != nil {
			return nil, archiveStats{}, c.transportErr("download archive", err)
		}
		defer resp.Body.Close()
	}
	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusConflict:
		return nil, archiveStats{}, errNoArchive
	default:
		if c.sameOrigin(resp.Request.URL) {
			return nil, archiveStats{}, c.errorFor(resp, resp.Request.URL)
		}
		return nil, archiveStats{}, fmt.Errorf("download archive: HTTP %d", resp.StatusCode)
	}
	return readArchive(resp.Body, skip)
}

// transportErr describes a failed request without its URL: Go's url.Error
// prints the full URL, and an archive download URL can carry a token.
func (c *client) transportErr(what string, err error) error {
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%s: timed out", what)
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	return fmt.Errorf("%s: %s", what, c.redact(err.Error()))
}

// code reads the repository's default-branch archive into memory and runs
// the code scanner and the package scanner on it. fromTree is true when the
// workflow files were read from the archive too, so the caller can skip the
// contents API.
func (s *scanner) code(ctx context.Context, r repo) (fromTree bool, err error) {
	target := "github:" + r.full()
	if r.Disabled {
		return false, nil
	}
	if r.Size != nil && *r.Size == 0 {
		return true, nil // empty repository: nothing to read
	}
	exclude := s.exclude
	if len(exclude) == 0 {
		exclude = reposcan.DefaultExcludes
	}
	tree, st, err := s.c.archive(ctx, r, reposcan.PathFilter(exclude))
	if err != nil {
		if errors.Is(err, errNoArchive) {
			s.note(target, "code", "no archive for the default branch (empty repository, or Contents read is missing); code not scanned")
			return false, nil
		}
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		return false, err
	}
	if st.truncated != "" {
		s.note(target, "code", fmt.Sprintf("%s: scanned the first %d files, results for this repository are partial", st.truncated, st.files))
	}
	if st.oversize > 0 {
		s.note(target, "code", fmt.Sprintf("%d file(s) larger than %d MiB skipped", st.oversize, reposcan.MaxFileSize>>20))
	}

	extra := map[string]string{}
	if r.Archived {
		extra["archived"] = "true"
	}
	if r.Visibility != "" {
		extra["repo_visibility"] = r.Visibility
	} else if r.Private {
		extra["repo_visibility"] = "private"
	}
	decorate := func(a *asset.CryptoAsset) {
		if a.Attributes == nil {
			a.Attributes = map[string]string{}
		}
		a.Attributes["repo"] = r.full()
		for k, v := range extra {
			a.Attributes[k] = v
		}
	}

	assets, notes, err := reposcan.ScanFS(ctx, tree, r.full(), reposcan.Options{})
	if err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		return false, fmt.Errorf("code scan failed: %s", s.c.redact(err.Error()))
	}
	for _, a := range assets {
		decorate(&a)
		s.add(a)
	}
	for _, n := range notes {
		s.note(n.Target, n.Probe, n.Detail)
	}

	// Package scanner: locations are relative to the tree; prefix them the
	// same way as code findings.
	pkgAssets, pkgNotes := scanPackages(tree)
	for _, a := range pkgAssets {
		if !strings.HasPrefix(a.Location, r.full()+"/") {
			a.Location = r.full() + "/" + strings.TrimPrefix(a.Location, "/")
		}
		if a.Source == "" {
			a.Source = asset.SourceRepo // packages.Scan leaves Source to the caller
		}
		reposcan.MarkTestPath(&a)
		decorate(&a)
		s.add(a)
	}
	for _, n := range pkgNotes {
		t := n.Target
		if !strings.HasPrefix(t, r.full()) {
			t = r.full() + "/" + strings.TrimPrefix(t, "/")
		}
		s.note(t, n.Probe, n.Detail)
	}

	if st.truncated != "" {
		return false, nil // the workflows directory may be missing: use the contents API
	}
	if entries, derr := fs.ReadDir(tree, workflowsDir); derr == nil {
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !(strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".yaml")) {
				continue
			}
			p := workflowsDir + "/" + name
			s.workflowFile(r, p, string(tree.files[p]))
		}
	}
	return true, nil
}
