package repo

import (
	"path"
	"strings"
)

// excluder matches root-relative, slash-separated paths against glob
// patterns where "**" matches zero or more whole segments.
type excluder struct {
	patterns [][]string // split on "/"
	names    []string   // patterns without a slash: match any path segment
}

func newExcluder(patterns []string) *excluder {
	e := &excluder{}
	for _, p := range patterns {
		p = strings.Trim(strings.TrimPrefix(strings.TrimSpace(p), "./"), "/")
		if p == "" {
			continue
		}
		if !strings.Contains(p, "/") && p != "**" {
			e.names = append(e.names, p)
			continue
		}
		e.patterns = append(e.patterns, strings.Split(p, "/"))
	}
	return e
}

// dir reports whether a directory, and so everything under it, is excluded.
func (e *excluder) dir(rel string) bool {
	segs := strings.Split(rel, "/")
	if e.nameMatch(segs[len(segs)-1]) {
		return true
	}
	for _, p := range e.patterns {
		if globMatch(p, segs) {
			return true
		}
		// "a/**" excludes the directory a itself.
		if n := len(p); n > 1 && p[n-1] == "**" && globMatch(p[:n-1], segs) {
			return true
		}
	}
	return false
}

// file reports whether a file is excluded.
func (e *excluder) file(rel string) bool {
	segs := strings.Split(rel, "/")
	if e.nameMatch(segs[len(segs)-1]) {
		return true
	}
	for _, p := range e.patterns {
		if globMatch(p, segs) {
			return true
		}
	}
	return false
}

func (e *excluder) nameMatch(name string) bool {
	for _, n := range e.names {
		if ok, _ := path.Match(n, name); ok {
			return true
		}
	}
	return false
}

// globMatch matches pattern segments against path segments.
func globMatch(pat, segs []string) bool {
	if len(pat) == 0 {
		return len(segs) == 0
	}
	if pat[0] == "**" {
		for i := 0; i <= len(segs); i++ {
			if globMatch(pat[1:], segs[i:]) {
				return true
			}
		}
		return false
	}
	if len(segs) == 0 {
		return false
	}
	if ok, _ := path.Match(pat[0], segs[0]); !ok {
		return false
	}
	return globMatch(pat[1:], segs[1:])
}
