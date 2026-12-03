package packages

import (
	_ "embed"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

//go:embed libraries.yaml
var librariesYAML []byte

// PQ status values of a table row.
const (
	PQSupported  = "supported"
	PQNone       = "none"
	PQUnverified = "unverified"
)

// Library is one row of libraries.yaml.
type Library struct {
	Name      string   `yaml:"name"`
	Aliases   []string `yaml:"aliases"`
	Ecosystem string   `yaml:"ecosystem"`
	Kind      string   `yaml:"kind"`
	Does      string   `yaml:"does"`
	// PQStatus is supported, none or unverified.
	PQStatus string `yaml:"pq_status"`
	// MinPQVersion is the first version with ML-KEM or ML-DSA support, or
	// with hybrid post-quantum key exchange on by default. Empty unless
	// PQStatus is supported.
	MinPQVersion string `yaml:"min_pq_version"`
	// AllVersions marks libraries that are post-quantum in every release.
	AllVersions bool `yaml:"all_versions"`
	// ClassicalRanges are ranges ">=A <B" above MinPQVersion that lack the
	// feature.
	ClassicalRanges []string `yaml:"classical_ranges"`
	PQFeature       string   `yaml:"pq_feature"`
	Pairing         bool     `yaml:"pairing"`
	PairingCurve    string   `yaml:"pairing_curve"`
	PairingExport   string   `yaml:"pairing_export"`
	// Runtime, on docker rows, names the runtime row the tag is compared to.
	Runtime string `yaml:"runtime"`
	Source  string `yaml:"source"`
	Note    string `yaml:"note"`
}

// Kinds and ecosystems a row may use.
var (
	Kinds      = []string{"tls", "jwt", "signing", "pairing", "general-crypto", "ssh", "runtime"}
	Ecosystems = []string{"go", "npm", "pypi", "cargo", "maven", "rubygems", "composer", "docker", "runtime", "system"}
)

type table struct {
	Checked   string    `yaml:"checked"`
	Libraries []Library `yaml:"libraries"`
	byKey     map[string]*Library
}

var loadTable = sync.OnceValues(func() (*table, error) { return parseTable(librariesYAML) })

func parseTable(data []byte) (*table, error) {
	var t table
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&t); err != nil {
		return nil, fmt.Errorf("libraries.yaml: %w", err)
	}
	t.byKey = map[string]*Library{}
	for i := range t.Libraries {
		l := &t.Libraries[i]
		if err := l.validate(); err != nil {
			return nil, fmt.Errorf("libraries.yaml row %d (%s/%s): %w", i, l.Ecosystem, l.Name, err)
		}
		for _, n := range append([]string{l.Name}, l.Aliases...) {
			k := l.Ecosystem + "\x00" + normalizeName(l.Ecosystem, n)
			if t.byKey[k] != nil {
				return nil, fmt.Errorf("libraries.yaml: duplicate %s/%s", l.Ecosystem, n)
			}
			t.byKey[k] = l
		}
	}
	for _, l := range t.Libraries {
		if l.Runtime != "" && t.byKey["runtime\x00"+l.Runtime] == nil {
			return nil, fmt.Errorf("libraries.yaml: %s/%s names unknown runtime %q", l.Ecosystem, l.Name, l.Runtime)
		}
	}
	return &t, nil
}

var rangeRe = regexp.MustCompile(`^>=(\S+) <(\S+)$`)

func (l *Library) validate() error {
	switch {
	case l.Name == "" || l.Does == "":
		return fmt.Errorf("needs name and does")
	case !slices.Contains(Ecosystems, l.Ecosystem):
		return fmt.Errorf("unknown ecosystem %q", l.Ecosystem)
	case !slices.Contains(Kinds, l.Kind):
		return fmt.Errorf("unknown kind %q", l.Kind)
	}
	if u, err := url.Parse(l.Source); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("every row must cite a source URL")
	}
	switch l.PQStatus {
	case PQSupported:
		if l.PQFeature == "" || (l.MinPQVersion == "") == !l.AllVersions {
			return fmt.Errorf("supported needs pq_feature and exactly one of min_pq_version, all_versions")
		}
		if l.MinPQVersion != "" {
			if _, ok := parseVersion(l.Ecosystem, l.MinPQVersion); !ok {
				return fmt.Errorf("min_pq_version %q does not parse", l.MinPQVersion)
			}
		}
	case PQNone, PQUnverified:
		if l.MinPQVersion != "" || l.AllVersions || l.PQFeature != "" {
			return fmt.Errorf("%s must not set min_pq_version, all_versions or pq_feature", l.PQStatus)
		}
		if l.Note == "" {
			return fmt.Errorf("%s needs a note saying what was checked", l.PQStatus)
		}
	default:
		return fmt.Errorf("pq_status must be supported, none or unverified")
	}
	for _, r := range l.ClassicalRanges {
		m := rangeRe.FindStringSubmatch(r)
		if m == nil {
			return fmt.Errorf("classical_ranges entry %q must look like \">=A <B\"", r)
		}
		for _, v := range m[1:] {
			if _, ok := parseVersion(l.Ecosystem, v); !ok {
				return fmt.Errorf("classical_ranges version %q does not parse", v)
			}
		}
	}
	if l.Pairing != (l.Kind == "pairing") {
		return fmt.Errorf("pairing: true and kind: pairing go together")
	}
	if l.Pairing && l.PairingCurve != AlgBLS12381 && l.PairingCurve != AlgBN254 {
		return fmt.Errorf("pairing_curve must be %s or %s", AlgBLS12381, AlgBN254)
	}
	return nil
}

var (
	pep503      = regexp.MustCompile(`[-_.]+`)
	goMajorPath = regexp.MustCompile(`/v\d+$`)
)

// normalizeName folds a package name the way its ecosystem compares names.
func normalizeName(eco, name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	switch eco {
	case "pypi":
		return pep503.ReplaceAllString(name, "-")
	case "go":
		return goMajorPath.ReplaceAllString(name, "")
	}
	return name
}

// Table returns a copy of the embedded library table.
func Table() ([]Library, error) {
	t, err := loadTable()
	if err != nil {
		return nil, err
	}
	return slices.Clone(t.Libraries), nil
}

// Checked returns the date the table's version claims were last verified.
func Checked() string {
	t, err := loadTable()
	if err != nil {
		return ""
	}
	return t.Checked
}

// Lookup finds the row for a package name in an ecosystem (go, npm, pypi,
// cargo, maven as "group:artifact", rubygems, composer, docker, runtime,
// system).
func Lookup(ecosystem, name string) (Library, bool) {
	t, err := loadTable()
	if err != nil {
		return Library{}, false
	}
	l := t.byKey[ecosystem+"\x00"+normalizeName(ecosystem, name)]
	if l == nil {
		return Library{}, false
	}
	return *l, true
}
