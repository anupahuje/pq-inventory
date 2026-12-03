// Package policy classifies CryptoAssets against a versioned profile and
// ranks the resulting findings.
package policy

import (
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
	"github.com/mvdmanish4/pq-inventory/profiles"
)

// Status is the classification of an asset under a profile.
type Status string

const (
	StatusAtRisk  Status = "at-risk"
	StatusLegacy  Status = "legacy"
	StatusStopgap Status = "stopgap"
	StatusPQReady Status = "pq-ready"
	StatusUnknown Status = "unknown"
)

// Basis says whether a rule rests on published guidance or on inference.
type Basis string

const (
	BasisGuidance  Basis = "guidance"
	BasisInference Basis = "inference"
)

// Match selects assets. An asset matches when its algorithm is in Algorithm,
// OR its family is in Family and its key size is within [MinBits, MaxBits].
// When MinBits or MaxBits is set, assets of unknown size never match on Family.
// Usage, when set, further restricts both branches.
type Match struct {
	Algorithm []string `yaml:"algorithm,omitempty" json:"algorithm,omitempty"`
	Family    []string `yaml:"family,omitempty" json:"family,omitempty"`
	MinBits   int      `yaml:"min_bits,omitempty" json:"min_bits,omitempty"`
	MaxBits   int      `yaml:"max_bits,omitempty" json:"max_bits,omitempty"`
	Usage     []string `yaml:"usage,omitempty" json:"usage,omitempty"`
}

// Rule is one profile rule.
type Rule struct {
	ID     string `yaml:"id" json:"id"`
	Title  string `yaml:"title,omitempty" json:"title,omitempty"` // what the rule asks for, in plain words
	Match  Match  `yaml:"match" json:"match"`
	Status Status `yaml:"status" json:"status"`
	Basis  Basis  `yaml:"basis" json:"basis"`
	Source string `yaml:"source" json:"source"`
	Note   string `yaml:"note,omitempty" json:"note,omitempty"`
	// Rationale is the commonly given reason for the status. It can rest on a
	// different basis than the status itself: e.g. the advisory (guidance)
	// says to replace P-256, but "weakened by a classical attack" is inference.
	Rationale       string `yaml:"rationale,omitempty" json:"rationale,omitempty"`
	RationaleBasis  Basis  `yaml:"rationale_basis,omitempty" json:"rationale_basis,omitempty"`
	RationaleSource string `yaml:"rationale_source,omitempty" json:"rationale_source,omitempty"`
}

// Profile is a versioned set of rules. The first matching rule wins.
type Profile struct {
	Name        string `yaml:"profile" json:"profile"`
	Version     int    `yaml:"version" json:"version"`
	Title       string `yaml:"title" json:"title"`
	Description string `yaml:"description" json:"description"`
	// BasedOn names the publication the rules come from; BasedOnURL links it.
	BasedOn    string `yaml:"based_on" json:"based_on"`
	BasedOnURL string `yaml:"based_on_url" json:"based_on_url"`
	Rules      []Rule `yaml:"rules" json:"rules"`
}

// DefaultProfile is the profile used when none is configured.
const DefaultProfile = "interim-2026-12"

// BuiltinNames lists the embedded profiles.
func BuiltinNames() []string {
	entries, _ := fs.Glob(profiles.FS, "*.yaml")
	var names []string
	for _, e := range entries {
		names = append(names, strings.TrimSuffix(e, ".yaml"))
	}
	return names
}

// Load returns a built-in profile by name, or reads a profile from a file
// path when nameOrPath ends in .yaml/.yml.
func Load(nameOrPath string) (*Profile, error) {
	var data []byte
	var err error
	if strings.HasSuffix(nameOrPath, ".yaml") || strings.HasSuffix(nameOrPath, ".yml") {
		data, err = os.ReadFile(nameOrPath)
	} else {
		data, err = profiles.FS.ReadFile(nameOrPath + ".yaml")
		if err != nil {
			return nil, fmt.Errorf("unknown profile %q (built-in: %s)", nameOrPath, strings.Join(BuiltinNames(), ", "))
		}
	}
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

// Parse decodes and validates a profile.
func Parse(data []byte) (*Profile, error) {
	var p Profile
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("parse profile: %w", err)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// Validate enforces that every rule cites a source and states its basis.
func (p *Profile) Validate() error {
	if p.Name == "" || p.Version == 0 {
		return fmt.Errorf("profile needs a name and a version")
	}
	seen := map[string]bool{}
	for i, r := range p.Rules {
		where := fmt.Sprintf("profile %s rule %d (%s)", p.Name, i, r.ID)
		if r.ID == "" || seen[r.ID] {
			return fmt.Errorf("%s: missing or duplicate id", where)
		}
		seen[r.ID] = true
		if strings.TrimSpace(r.Source) == "" {
			return fmt.Errorf("%s: every rule must cite a source", where)
		}
		if r.Basis != BasisGuidance && r.Basis != BasisInference {
			return fmt.Errorf("%s: basis must be guidance or inference", where)
		}
		switch r.Status {
		case StatusAtRisk, StatusLegacy, StatusStopgap, StatusPQReady, StatusUnknown:
		default:
			return fmt.Errorf("%s: invalid status %q", where, r.Status)
		}
		if r.Rationale != "" {
			if r.RationaleBasis != BasisGuidance && r.RationaleBasis != BasisInference {
				return fmt.Errorf("%s: rationale needs rationale_basis guidance or inference", where)
			}
			if strings.TrimSpace(r.RationaleSource) == "" {
				return fmt.Errorf("%s: rationale must cite rationale_source", where)
			}
		}
		if len(r.Match.Algorithm) == 0 && len(r.Match.Family) == 0 {
			return fmt.Errorf("%s: match needs algorithm or family", where)
		}
	}
	return nil
}

var sizeSuffix = regexp.MustCompile(`^(?:RSA|DSA|DH)-(\d+)$`)

// Bits returns the key size of an asset, from KeyBits or the algorithm name.
func Bits(a asset.CryptoAsset) int {
	if a.KeyBits > 0 {
		return a.KeyBits
	}
	if m := sizeSuffix.FindStringSubmatch(a.Algorithm); m != nil {
		n, _ := strconv.Atoi(m[1])
		return n
	}
	return 0
}

func (m Match) matches(a asset.CryptoAsset) bool {
	if len(m.Usage) > 0 && !slices.Contains(m.Usage, string(a.Usage)) {
		return false
	}
	if slices.Contains(m.Algorithm, a.Algorithm) {
		return true
	}
	if !slices.Contains(m.Family, asset.Family(a.Algorithm)) {
		return false
	}
	if m.MinBits == 0 && m.MaxBits == 0 {
		return true
	}
	bits := Bits(a)
	if bits == 0 {
		return false
	}
	if m.MinBits > 0 && bits < m.MinBits {
		return false
	}
	if m.MaxBits > 0 && bits > m.MaxBits {
		return false
	}
	return true
}

// Classification is the outcome of applying a profile to one asset.
type Classification struct {
	Status    Status `json:"status"`
	Basis     Basis  `json:"basis,omitempty"`
	RuleID    string `json:"rule_id,omitempty"`
	RuleTitle string `json:"rule_title,omitempty"`
	Source    string `json:"source,omitempty"`
	Note      string `json:"note,omitempty"`

	Rationale       string `json:"rationale,omitempty"`
	RationaleBasis  Basis  `json:"rationale_basis,omitempty"`
	RationaleSource string `json:"rationale_source,omitempty"`
}

// Classify applies the first matching rule. Assets no rule matches are
// "unknown".
func (p *Profile) Classify(a asset.CryptoAsset) Classification {
	for _, r := range p.Rules {
		if r.Match.matches(a) {
			return Classification{Status: r.Status, Basis: r.Basis, RuleID: r.ID, RuleTitle: r.Title, Source: r.Source, Note: r.Note,
				Rationale: r.Rationale, RationaleBasis: r.RationaleBasis, RationaleSource: r.RationaleSource}
		}
	}
	return Classification{Status: StatusUnknown, Note: "No rule in this profile matches the algorithm. Review it by hand."}
}
