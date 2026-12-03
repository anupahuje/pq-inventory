package packages

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"path"
	"regexp"
	"strings"
)

type parser func(text string) ([]dep, error)

// parserFor picks a parser by file name, or nil.
func parserFor(p string) parser {
	base := path.Base(p)
	lower := strings.ToLower(base)
	switch base {
	case "go.mod":
		return parseGoMod
	case "package-lock.json", "npm-shrinkwrap.json":
		return parsePackageLock
	case "pnpm-lock.yaml":
		return parsePnpmLock
	case "yarn.lock":
		return parseYarnLock
	case "package.json":
		return parsePackageJSON
	case "poetry.lock", "uv.lock":
		return func(t string) ([]dep, error) { return parseTOMLLock("pypi", t) }
	case "Cargo.lock":
		return func(t string) ([]dep, error) { return parseTOMLLock("cargo", t) }
	case "Pipfile.lock":
		return parsePipfileLock
	case "pyproject.toml":
		return parsePyproject
	case "pom.xml":
		return parsePOM
	case "build.gradle", "build.gradle.kts":
		return parseGradle
	case "Gemfile.lock":
		return parseGemfileLock
	case "composer.lock":
		return parseComposerLock
	}
	switch {
	case strings.HasSuffix(lower, ".txt") && (strings.HasPrefix(lower, "requirements") || strings.HasPrefix(lower, "constraints") ||
		path.Base(path.Dir(p)) == "requirements"):
		return parseRequirements
	case lower == "dockerfile" || lower == "containerfile" || strings.HasPrefix(lower, "dockerfile.") || strings.HasSuffix(lower, ".dockerfile"):
		return parseDockerfile
	}
	return nil
}

// ---- Go

var (
	goLine        = regexp.MustCompile(`^go\s+(\d+(?:\.\d+){1,2}(?:(?:rc|beta)\d+)?)\s*(?://.*)?$`)
	toolchainLine = regexp.MustCompile(`^toolchain\s+go(\S+)`)
	requireLine   = regexp.MustCompile(`^(?:require\s+)?(\S+)\s+(v\S+)`)
)

// parseGoMod reads the go directive, the toolchain line and requirements.
// The go directive is what is compared: it selects the GODEBUG defaults of a
// main module, so "go 1.23" keeps X25519MLKEM768 off even under a newer
// toolchain. The toolchain line is recorded as an attribute.
func parseGoMod(text string) ([]dep, error) {
	var deps []dep
	var goDep *dep
	toolchain := ""
	block := ""
	for i, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case line == "" || strings.HasPrefix(line, "//"):
			continue
		case line == ")":
			block = ""
			continue
		case strings.HasSuffix(line, "("):
			block = strings.TrimSpace(strings.TrimSuffix(line, "("))
			continue
		}
		if block == "" {
			if m := goLine.FindStringSubmatch(line); m != nil {
				goDep = &dep{eco: "runtime", name: "go", version: m[1], line: i + 1, locked: true}
				continue
			}
			if m := toolchainLine.FindStringSubmatch(line); m != nil {
				toolchain = m[1]
				continue
			}
		}
		if block == "require" || block == "" && strings.HasPrefix(line, "require ") {
			if m := requireLine.FindStringSubmatch(line); m != nil {
				d := dep{eco: "go", name: m[1], version: strings.TrimPrefix(m[2], "v"), line: i + 1, locked: true}
				if strings.Contains(line, "// indirect") {
					d.extra = map[string]string{"indirect": "true"}
				}
				deps = append(deps, d)
			}
		}
	}
	if goDep != nil {
		goDep.extra = map[string]string{"go_directive": goDep.version}
		if toolchain != "" {
			goDep.extra["toolchain"] = toolchain
		}
		deps = append([]dep{*goDep}, deps...)
	}
	return deps, nil
}

// ---- npm

type lockV1Dep struct {
	Version      string               `json:"version"`
	Dependencies map[string]lockV1Dep `json:"dependencies"`
}

// parsePackageLock reads package-lock.json v2 and v3 ("packages") and falls
// back to the v1 "dependencies" tree.
func parsePackageLock(text string) ([]dep, error) {
	var lock struct {
		Packages map[string]struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Link    bool   `json:"link"`
		} `json:"packages"`
		Dependencies map[string]lockV1Dep `json:"dependencies"`
	}
	if err := json.Unmarshal([]byte(text), &lock); err != nil {
		return nil, err
	}
	var deps []dep
	for key, pkg := range lock.Packages {
		i := strings.LastIndex(key, "node_modules/")
		if i < 0 || pkg.Link || pkg.Version == "" {
			continue // the root project, workspaces and links
		}
		name := key[i+len("node_modules/"):]
		if pkg.Name != "" {
			name = pkg.Name // npm alias
		}
		deps = append(deps, dep{eco: "npm", name: name, version: pkg.Version, line: lineOf(text, `"`+key+`"`), locked: true})
	}
	if len(lock.Packages) == 0 {
		var walk func(map[string]lockV1Dep)
		walk = func(m map[string]lockV1Dep) {
			for name, d := range m {
				if d.Version != "" {
					deps = append(deps, dep{eco: "npm", name: name, version: d.Version, line: lineOf(text, `"`+name+`": {`), locked: true})
				}
				walk(d.Dependencies)
			}
		}
		walk(lock.Dependencies)
	}
	return deps, nil
}

var (
	// "/@scope/name@1.2.3(peer@1):", "'@scope/name@1.2.3':", "/name/1.2.3_peer:"
	pnpmKey = regexp.MustCompile(`^  ['"]?/?((?:@[^/@\s'"]+/)?[^/@\s'"]+)[@/](\d[^:('"\s_]*)[^:]*['"]?:\s*$`)
	topKey  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*:`)
)

func parsePnpmLock(text string) ([]dep, error) {
	var deps []dep
	section := ""
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if topKey.MatchString(line) {
			section = strings.SplitN(line, ":", 2)[0]
			continue
		}
		if section != "packages" {
			continue
		}
		if m := pnpmKey.FindStringSubmatch(line); m != nil {
			deps = append(deps, dep{eco: "npm", name: m[1], version: m[2], line: i + 1, locked: true})
		}
	}
	return deps, nil
}

var yarnVersion = regexp.MustCompile(`^\s+version:?\s+"?([^"\s]+)"?\s*$`)

// parseYarnLock reads yarn.lock v1 and Berry (v2+) files.
func parseYarnLock(text string) ([]dep, error) {
	var deps []dep
	name, line := "", 0
	for i, raw := range strings.Split(text, "\n") {
		raw = strings.TrimRight(raw, "\r")
		if raw == "" || strings.HasPrefix(raw, "#") {
			continue
		}
		if raw[0] != ' ' && strings.HasSuffix(raw, ":") {
			spec := strings.Trim(strings.TrimSpace(strings.SplitN(strings.TrimSuffix(raw, ":"), ",", 2)[0]), `"`)
			name, line = "", i+1
			if at := strings.LastIndex(spec, "@"); at > 0 {
				name = spec[:at]
				if j := strings.Index(name[1:], "@"); j >= 0 { // "name@npm:^1" split at the first @ after a scope
					name = name[:j+1]
				}
			}
			continue
		}
		if m := yarnVersion.FindStringSubmatch(raw); m != nil && name != "" {
			deps = append(deps, dep{eco: "npm", name: name, version: m[1], line: line, locked: true})
			name = ""
		}
	}
	return deps, nil
}

// parsePackageJSON reads dependency ranges (used only when no lockfile sits
// beside the file) and engines.node.
func parsePackageJSON(text string) ([]dep, error) {
	var pkg struct {
		Engines              map[string]string `json:"engines"`
		Dependencies         map[string]string `json:"dependencies"`
		DevDependencies      map[string]string `json:"devDependencies"`
		OptionalDependencies map[string]string `json:"optionalDependencies"`
		PeerDependencies     map[string]string `json:"peerDependencies"`
	}
	if err := json.Unmarshal([]byte(text), &pkg); err != nil {
		return nil, err
	}
	var deps []dep
	if v := strings.TrimSpace(pkg.Engines["node"]); v != "" {
		c := parseConstraint("npm", v)
		deps = append(deps, dep{eco: "runtime", name: "node", version: c.lo, want: &c, line: lineOf(text, `"node"`),
			extra: map[string]string{"declared_in": "engines.node"}})
	}
	for _, m := range []map[string]string{pkg.Dependencies, pkg.DevDependencies, pkg.OptionalDependencies, pkg.PeerDependencies} {
		for name, spec := range m {
			c := parseConstraint("npm", spec)
			deps = append(deps, dep{eco: "npm", name: name, version: c.lo, want: &c, locked: c.pinned, line: lineOf(text, `"`+name+`"`)})
		}
	}
	return deps, nil
}

// ---- Python

var reqLine = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*)$`)

// parseRequirement reads one PEP 508 requirement ("name[extra]>=1,<2 ; marker").
func parseRequirement(s string, line int) (dep, bool) {
	if i := strings.Index(s, " #"); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), `\`))
	if s == "" || s[0] == '#' || s[0] == '-' {
		return dep{}, false
	}
	if i := strings.Index(s, ";"); i >= 0 {
		s = s[:i]
	}
	if i := strings.Index(s, " --"); i >= 0 { // --hash=... on the same line
		s = s[:i]
	}
	m := reqLine.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return dep{}, false
	}
	spec := strings.Trim(strings.TrimSpace(m[2]), "()")
	if strings.HasPrefix(spec, "@") { // direct URL reference
		spec = ""
	}
	c := parseConstraint("pypi", spec)
	return dep{eco: "pypi", name: m[1], version: c.lo, want: &c, locked: c.pinned, line: line}, true
}

func parseRequirements(text string) ([]dep, error) {
	var deps []dep
	for i, line := range strings.Split(text, "\n") {
		if d, ok := parseRequirement(line, i+1); ok {
			deps = append(deps, d)
		}
	}
	return deps, nil
}

var (
	tomlSection = regexp.MustCompile(`^\s*(\[\[?)\s*([^\]]+?)\s*\]\]?\s*(?:#.*)?$`)
	tomlString  = regexp.MustCompile(`^\s*([A-Za-z0-9_."-]+)\s*=\s*"([^"]*)"`)
	quoted      = regexp.MustCompile(`"([^"]*)"|'([^']*)'`)
)

// parseTOMLLock reads the [[package]] tables of poetry.lock, uv.lock and
// Cargo.lock. Only name and version are needed, so the file is read line by
// line, which also gives line numbers.
func parseTOMLLock(eco, text string) ([]dep, error) {
	var deps []dep
	inPkg := false
	cur := -1
	for i, line := range strings.Split(text, "\n") {
		if m := tomlSection.FindStringSubmatch(line); m != nil {
			inPkg = m[1] == "[[" && m[2] == "package"
			if inPkg {
				deps = append(deps, dep{eco: eco, line: i + 1, locked: true})
				cur = len(deps) - 1
			}
			continue
		}
		if !inPkg {
			continue
		}
		if m := tomlString.FindStringSubmatch(line); m != nil {
			switch m[1] {
			case "name":
				deps[cur].name, deps[cur].line = m[2], i+1
			case "version":
				deps[cur].version = m[2]
			}
		}
	}
	return deps, nil
}

func parsePipfileLock(text string) ([]dep, error) {
	var lock map[string]json.RawMessage
	if err := json.Unmarshal([]byte(text), &lock); err != nil {
		return nil, err
	}
	var deps []dep
	for _, section := range []string{"default", "develop"} {
		var pkgs map[string]struct {
			Version string `json:"version"`
		}
		if json.Unmarshal(lock[section], &pkgs) != nil {
			continue
		}
		for name, p := range pkgs {
			deps = append(deps, dep{eco: "pypi", name: name, version: strings.TrimPrefix(p.Version, "=="),
				line: lineOf(text, `"`+name+`"`), locked: p.Version != ""})
		}
	}
	return deps, nil
}

var (
	poetrySection = regexp.MustCompile(`^tool\.poetry\.(?:dependencies|dev-dependencies|group\.[^.]+\.dependencies)$`)
	poetryDep     = regexp.MustCompile(`^\s*"?([A-Za-z0-9][A-Za-z0-9._-]*)"?\s*=\s*(.+)$`)
	poetryVersion = regexp.MustCompile(`version\s*=\s*"([^"]*)"`)
	arrayStart    = regexp.MustCompile(`^\s*([A-Za-z0-9_-]+)\s*=\s*\[`)
)

// parsePyproject reads [project] dependencies, optional dependencies,
// dependency groups and Poetry's dependency tables.
func parsePyproject(text string) ([]dep, error) {
	var deps []dep
	section := ""
	inArray := false
	for i, line := range strings.Split(text, "\n") {
		if !inArray {
			if m := tomlSection.FindStringSubmatch(line); m != nil {
				section = m[2]
				continue
			}
		}
		switch {
		case section == "project" || section == "project.optional-dependencies" || section == "dependency-groups":
			rest := line
			if !inArray {
				m := arrayStart.FindStringSubmatch(line)
				if m == nil || section == "project" && m[1] != "dependencies" {
					continue
				}
				inArray = true
				rest = line[len(m[0]):]
			}
			if j := strings.Index(rest, "#"); j >= 0 && !strings.Contains(rest[j:], `"`) {
				rest = rest[:j]
			}
			for _, q := range quoted.FindAllStringSubmatch(rest, -1) {
				if d, ok := parseRequirement(q[1]+q[2], i+1); ok {
					deps = append(deps, d)
				}
			}
			if strings.Contains(quoted.ReplaceAllString(rest, ""), "]") {
				inArray = false
			}
		case poetrySection.MatchString(section):
			m := poetryDep.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			spec := strings.TrimSpace(m[2])
			if strings.HasPrefix(spec, "{") {
				v := poetryVersion.FindStringSubmatch(spec)
				if v == nil {
					spec = ""
				} else {
					spec = v[1]
				}
			} else if q := quoted.FindStringSubmatch(spec); q != nil {
				spec = q[1] + q[2]
			}
			c := parseConstraint("pypi", spec)
			deps = append(deps, dep{eco: "pypi", name: m[1], version: c.lo, want: &c, locked: c.pinned, line: i + 1})
		}
	}
	return deps, nil
}

// ---- Java

var mavenProp = regexp.MustCompile(`\$\{([^}]+)\}`)

// parsePOM reads <dependency> elements. Versions that come from a parent
// POM or a BOM are not resolved: those dependencies are reported without a
// version.
func parsePOM(text string) ([]dep, error) {
	dec := xml.NewDecoder(strings.NewReader(text))
	dec.Strict = false
	props := map[string]string{}
	var found []pomDep
	var stack []string
	var cur *pomDep
	var chars strings.Builder
	for {
		off := dec.InputOffset()
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return pomDeps(found, props), err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			stack = append(stack, t.Name.Local)
			chars.Reset()
			if t.Name.Local == "dependency" {
				cur = &pomDep{line: lineAt(text, int(off)+1)}
			}
		case xml.CharData:
			chars.Write(t)
		case xml.EndElement:
			val := strings.TrimSpace(chars.String())
			chars.Reset()
			n := len(stack)
			parent := ""
			if n >= 2 {
				parent = stack[n-2]
			}
			switch {
			case t.Name.Local == "dependency" && cur != nil:
				found = append(found, *cur)
				cur = nil
			case cur != nil && parent == "dependency":
				switch t.Name.Local {
				case "groupId":
					cur.group = val
				case "artifactId":
					cur.artifact = val
				case "version":
					cur.version = val
				}
			case parent == "properties" && n == 3:
				props[t.Name.Local] = val
			case t.Name.Local == "version" && n == 2:
				props["project.version"] = val
			}
			if n > 0 {
				stack = stack[:n-1]
			}
		}
	}
	return pomDeps(found, props), nil
}

type pomDep struct {
	group, artifact, version string
	line                     int
}

func pomDeps(found []pomDep, props map[string]string) []dep {
	var deps []dep
	for _, p := range found {
		if p.group == "" || p.artifact == "" {
			continue
		}
		v := mavenProp.ReplaceAllStringFunc(p.version, func(s string) string {
			if r, ok := props[s[2:len(s)-1]]; ok {
				return r
			}
			return s
		})
		if strings.Contains(v, "${") || strings.ContainsAny(v, "[(,") { // unresolved property or version range
			v = ""
		}
		deps = append(deps, dep{eco: "maven", name: p.group + ":" + p.artifact, version: v, line: p.line, locked: v != ""})
	}
	return deps
}

var (
	gradleCoord = regexp.MustCompile(`["']([A-Za-z0-9_.\-]+):([A-Za-z0-9_.\-]+):([^"'@\s:]+)(?:@[a-z]+)?["']`)
	gradleMap   = regexp.MustCompile(`group\s*[:=]\s*["']([^"']+)["']\s*,\s*name\s*[:=]\s*["']([^"']+)["']\s*,\s*version\s*[:=]\s*["']([^"']+)["']`)
)

// parseGradle reads simple "group:artifact:version" coordinates and the
// group/name/version map form. Version catalogs and variables are not
// resolved.
func parseGradle(text string) ([]dep, error) {
	var deps []dep
	for i, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "//") {
			continue
		}
		for _, re := range []*regexp.Regexp{gradleCoord, gradleMap} {
			for _, m := range re.FindAllStringSubmatch(line, -1) {
				v := m[3]
				if strings.ContainsAny(v, "$+[(") { // variable or dynamic version
					v = ""
				}
				deps = append(deps, dep{eco: "maven", name: m[1] + ":" + m[2], version: v, line: i + 1, locked: v != ""})
			}
		}
	}
	return deps, nil
}

// ---- Ruby, PHP

var gemSpec = regexp.MustCompile(`^    ([A-Za-z0-9_.\-]+) \(([^)\s]+)\)\s*$`)

func parseGemfileLock(text string) ([]dep, error) {
	var deps []dep
	for i, line := range strings.Split(text, "\n") {
		if m := gemSpec.FindStringSubmatch(strings.TrimRight(line, "\r")); m != nil {
			deps = append(deps, dep{eco: "rubygems", name: m[1], version: m[2], line: i + 1, locked: true})
		}
	}
	return deps, nil
}

func parseComposerLock(text string) ([]dep, error) {
	type pkg struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	var lock struct {
		Packages    []pkg `json:"packages"`
		PackagesDev []pkg `json:"packages-dev"`
	}
	if err := json.Unmarshal([]byte(text), &lock); err != nil {
		return nil, err
	}
	var deps []dep
	for _, p := range append(lock.Packages, lock.PackagesDev...) {
		deps = append(deps, dep{eco: "composer", name: p.Name, version: p.Version, line: lineOf(text, `"`+p.Name+`"`), locked: true})
	}
	return deps, nil
}

// ---- Dockerfile

var (
	fromLine   = regexp.MustCompile(`(?i)^\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?`)
	tagVersion = regexp.MustCompile(`^v?(\d+(?:\.\d+){0,2})(?:$|[-_.])`)
)

// parseDockerfile reads FROM lines. The image name and tag are recorded as
// written. Only tags that name a runtime version (node:22, golang:1.23) are
// compared to anything; nothing is assumed about the OpenSSL inside a
// distribution image.
func parseDockerfile(text string) ([]dep, error) {
	var deps []dep
	stages := map[string]bool{}
	for i, line := range strings.Split(text, "\n") {
		m := fromLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		ref := m[1]
		if stages[strings.ToLower(ref)] || strings.EqualFold(ref, "scratch") || strings.Contains(ref, "$") {
			if m[2] != "" {
				stages[strings.ToLower(m[2])] = true
			}
			continue
		}
		if m[2] != "" {
			stages[strings.ToLower(m[2])] = true
		}
		image := ref
		if at := strings.Index(image, "@"); at >= 0 {
			image = image[:at] // digest
		}
		repo, tag := image, ""
		if c := strings.LastIndex(image, ":"); c > strings.LastIndex(image, "/") {
			repo, tag = image[:c], image[c+1:]
		}
		name := path.Base(repo)
		if _, ok := Lookup("docker", repo); ok {
			name = repo
		}
		ver := ""
		if v := tagVersion.FindStringSubmatch(tag); v != nil {
			ver = v[1]
		}
		deps = append(deps, dep{eco: "docker", name: name, version: ver, line: i + 1, image: image, locked: ver != "",
			extra: map[string]string{"image_tag": tag}})
	}
	return deps, nil
}
