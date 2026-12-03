package packages

import (
	"regexp"
	"strconv"
	"strings"
)

// version is a parsed version in any of the supported schemes: semantic
// versions (npm, Cargo, Go modules including pseudo-versions, Composer),
// PEP 440 (PyPI), and the dotted versions with qualifiers used by Maven and
// RubyGems.
type version struct {
	epoch int
	rel   []int
	// stage orders versions that share a release: 0 dev release, 1
	// pre-release, 2 final, 3 post release.
	stage int
	pre   []string
	post  int
	dev   bool
}

var (
	pep440 = regexp.MustCompile(`^(?:(\d+)!)?(\d+(?:\.\d+)*)` +
		`(?:[-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?(\d*))?` +
		`(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d*))?` +
		`(?:[-_.]?(dev)[-_.]?(\d*))?$`)
	// releaseQualifier lists qualifiers that do not make a version a
	// pre-release (Maven "1.8.0.Final", "33.0.0-jre").
	releaseQualifier = regexp.MustCompile(`^(final|release|ga|jre|android|jdk\d*|sp\d*|incompatible)$`)
	digits           = regexp.MustCompile(`^\d+$`)
)

// parseVersion parses s for the given ecosystem. ok is false when s is not a
// version this package understands (a branch name, a URL, a wildcard).
func parseVersion(eco, s string) (version, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "go") // toolchain go1.24.1
	s = strings.TrimPrefix(s, "v")
	if i := strings.IndexByte(s, '+'); i >= 0 { // build metadata, PEP 440 local version
		s = s[:i]
	}
	if s == "" || s[0] < '0' || s[0] > '9' {
		return version{}, false
	}
	if eco == "pypi" {
		return parsePEP440(s)
	}
	return parseSemverLike(s)
}

func parsePEP440(s string) (version, bool) {
	m := pep440.FindStringSubmatch(s)
	if m == nil {
		return version{}, false
	}
	v := version{stage: 2}
	v.epoch, _ = strconv.Atoi(m[1])
	v.rel = ints(m[2])
	if m[3] != "" {
		v.stage = 1
		kind := m[3]
		switch kind {
		case "alpha":
			kind = "a"
		case "beta":
			kind = "b"
		case "c", "pre", "preview":
			kind = "rc"
		}
		n := m[4]
		if n == "" {
			n = "0"
		}
		v.pre = []string{kind, n}
	}
	if m[5] != "" || m[6] != "" {
		if v.stage == 2 {
			v.stage = 3
		}
		v.post, _ = strconv.Atoi(m[5] + m[7])
	}
	if m[8] != "" {
		v.dev = true
		if v.stage == 2 {
			v.stage = 0
		}
	}
	return v, true
}

func parseSemverLike(s string) (version, bool) {
	v := version{stage: 2}
	core, pre, _ := strings.Cut(s, "-")
	var extra []string
	for i, part := range strings.Split(core, ".") {
		if len(extra) == 0 && digits.MatchString(part) {
			n, err := strconv.Atoi(part)
			if err != nil {
				return version{}, false
			}
			v.rel = append(v.rel, n)
			continue
		}
		if i == 0 {
			return version{}, false
		}
		extra = append(extra, part)
	}
	var ids []string
	for _, e := range extra { // "1.8.0.Final", RubyGems "2.0.0.rc1"
		if !releaseQualifier.MatchString(e) {
			ids = append(ids, e)
		}
	}
	if pre != "" && !releaseQualifier.MatchString(pre) {
		ids = append(ids, strings.FieldsFunc(pre, func(r rune) bool { return r == '.' || r == '-' })...)
	}
	if len(ids) > 0 {
		v.stage = 1
		v.pre = ids
	}
	return v, true
}

func ints(s string) []int {
	var out []int
	for _, p := range strings.Split(s, ".") {
		n, _ := strconv.Atoi(p)
		out = append(out, n)
	}
	return out
}

func relAt(r []int, i int) int {
	if i < len(r) {
		return r[i]
	}
	return 0
}

// compare returns -1, 0 or 1.
func (v version) compare(o version) int {
	if c := cmpInt(v.epoch, o.epoch); c != 0 {
		return c
	}
	for i := 0; i < max(len(v.rel), len(o.rel)); i++ {
		if c := cmpInt(relAt(v.rel, i), relAt(o.rel, i)); c != 0 {
			return c
		}
	}
	if c := cmpInt(v.stage, o.stage); c != 0 {
		return c
	}
	for i := 0; i < max(len(v.pre), len(o.pre)); i++ {
		if i >= len(v.pre) {
			return -1 // fewer pre-release identifiers sorts first (semver 11.4.4)
		}
		if i >= len(o.pre) {
			return 1
		}
		if c := cmpIdent(v.pre[i], o.pre[i]); c != 0 {
			return c
		}
	}
	if c := cmpInt(v.post, o.post); c != 0 {
		return c
	}
	switch {
	case v.dev && !o.dev:
		return -1
	case !v.dev && o.dev:
		return 1
	}
	return 0
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// cmpIdent compares semver pre-release identifiers: numeric ones numerically
// and before alphanumeric ones.
func cmpIdent(a, b string) int {
	an, bn := digits.MatchString(a), digits.MatchString(b)
	switch {
	case an && bn:
		if len(a) != len(b) { // may exceed int (pseudo-version timestamps fit, but be safe)
			a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
			if c := cmpInt(len(a), len(b)); c != 0 {
				return c
			}
		}
		return strings.Compare(a, b)
	case an:
		return -1
	case bn:
		return 1
	}
	return strings.Compare(a, b)
}

// compareVersions compares two version strings of one ecosystem. ok is false
// when either does not parse.
func compareVersions(eco, a, b string) (c int, ok bool) {
	va, oka := parseVersion(eco, a)
	vb, okb := parseVersion(eco, b)
	if !oka || !okb {
		return 0, false
	}
	return va.compare(vb), true
}

// straddles reports whether v is a partial version ("22", "1") whose
// releases lie on both sides of threshold t ("22.20.0"), so that comparing
// them says nothing. "23" does not straddle "23.0.0".
func (v version) straddles(t version) bool {
	if v.stage != 2 || len(v.rel) >= len(t.rel) {
		return false
	}
	for i, n := range v.rel {
		if t.rel[i] != n {
			return false
		}
	}
	for _, n := range t.rel[len(v.rel):] {
		if n != 0 {
			return true
		}
	}
	return false
}

// constraint is the range a manifest allows: lo <= version, and version < hi
// (or <= hi when hiIncl). Empty bounds are open. pinned means exactly lo.
type constraint struct {
	lo, hi string
	hiIncl bool
	pinned bool
	raw    string
}

var constraintTok = regexp.MustCompile(`^(===|==|~=|~>|>=|<=|!=|=|>|<|\^|~)?\s*v?([0-9][0-9A-Za-z.*+!_-]*)$`)

// parseConstraint reads a version requirement as written in package.json,
// requirements files, pyproject.toml and Gradle files. A bare version is
// read as exact.
func parseConstraint(eco, s string) constraint {
	c := constraint{raw: strings.TrimSpace(s)}
	s = strings.TrimSpace(strings.Trim(c.raw, `"'`))
	if s == "" || s == "*" || strings.Contains(s, "||") || strings.Contains(s, "://") {
		return c
	}
	// "1.2.3 - 2.0.0" hyphen ranges and "> 1" spacing: glue operators to versions.
	s = regexp.MustCompile(`([<>=~^!]+)\s+`).ReplaceAllString(s, "$1")
	toks := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })
	for _, tok := range toks {
		m := constraintTok.FindStringSubmatch(tok)
		if m == nil {
			return constraint{raw: c.raw}
		}
		op, ver := m[1], m[2]
		wild := strings.HasSuffix(ver, ".*") || strings.HasSuffix(ver, ".x")
		ver = strings.TrimSuffix(strings.TrimSuffix(ver, ".*"), ".x")
		v, ok := parseVersion(eco, ver)
		if !ok {
			return constraint{raw: c.raw}
		}
		switch {
		case wild:
			c.lo, c.hi = ver, bump(v.rel, len(v.rel)-1)
		case op == "", op == "==", op == "===", op == "=":
			c.lo, c.pinned = ver, len(toks) == 1
		case op == ">=", op == ">":
			c.lo = ver
		case op == "<":
			c.hi, c.hiIncl = ver, false
		case op == "<=":
			c.hi, c.hiIncl = ver, true
		case op == "^":
			c.lo = ver
			i := 0
			for i < len(v.rel)-1 && v.rel[i] == 0 {
				i++
			}
			c.hi = bump(v.rel, i)
		case op == "~", op == "~=", op == "~>":
			c.lo = ver
			i := len(v.rel) - 2
			if op == "~" && len(v.rel) >= 2 {
				i = 1
			}
			if i < 0 {
				i = 0
			}
			c.hi = bump(v.rel, i)
		case op == "!=":
		}
	}
	return c
}

// bump returns the release with component i incremented and the rest dropped.
func bump(rel []int, i int) string {
	parts := make([]string, 0, i+1)
	for j := 0; j <= i && j < len(rel); j++ {
		n := rel[j]
		if j == i {
			n++
		}
		parts = append(parts, strconv.Itoa(n))
	}
	return strings.Join(parts, ".")
}
