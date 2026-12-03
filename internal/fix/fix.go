// Package fix attaches a concrete remediation to each finding, from recipe
// data files.
package fix

import (
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
	"github.com/mvdmanish4/pq-inventory/internal/policy"
	"github.com/mvdmanish4/pq-inventory/recipes"
)

// Action categories mirror the steps of NSA PP-26-4956.
const (
	ActionTLSConfig    = "tls-config"
	ActionCertificates = "certificates-pki"
	ActionUpgrade      = "upgrade"
	ActionCannotFixYet = "cannot-fix-yet"
	ActionNone         = "none"
)

// Actions lists categories in report order, with display titles.
var Actions = []struct{ ID, Title string }{
	{ActionTLSConfig, "Change TLS and SSH configuration"},
	{ActionCertificates, "Replace certificates, keys and signing"},
	{ActionUpgrade, "Upgrade software to enable post-quantum"},
	{ActionCannotFixYet, "Cannot fix yet: track in the mitigation plan"},
	{ActionNone, "No change needed"},
}

// strList accepts a YAML scalar or a list.
type strList []string

func (s *strList) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*s = []string{n.Value}
		return nil
	}
	var l []string
	if err := n.Decode(&l); err != nil {
		return err
	}
	*s = l
	return nil
}

type match struct {
	Source         []string           `yaml:"source"`
	Usage          []string           `yaml:"usage"`
	Status         []string           `yaml:"status"`
	Algorithm      []string           `yaml:"algorithm"`
	Family         []string           `yaml:"family"`
	LocationPrefix []string           `yaml:"location_prefix"`
	Attr           map[string]strList `yaml:"attr"`
}

// Recipe is one remediation.
type Recipe struct {
	ID         string   `yaml:"id"`
	Match      match    `yaml:"match"`
	Action     string   `yaml:"action"`
	Title      string   `yaml:"title"`
	Steps      []string `yaml:"steps"`
	References []string `yaml:"references"`
}

// Book is an ordered set of recipes. The first match wins.
type Book struct{ Recipes []Recipe }

// Load reads the built-in recipes. generic.yaml is always last.
func Load() (*Book, error) {
	files, err := fs.Glob(recipes.FS, "*.yaml")
	if err != nil {
		return nil, err
	}
	sort.SliceStable(files, func(i, j int) bool {
		return files[j] == "generic.yaml" && files[i] != "generic.yaml"
	})
	b := &Book{}
	for _, f := range files {
		data, err := recipes.FS.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var doc struct {
			Recipes []Recipe `yaml:"recipes"`
		}
		dec := yaml.NewDecoder(strings.NewReader(string(data)))
		dec.KnownFields(true)
		if err := dec.Decode(&doc); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		for _, r := range doc.Recipes {
			if r.ID == "" || r.Title == "" || len(r.Steps) == 0 {
				return nil, fmt.Errorf("%s: recipe %q needs id, title and steps", f, r.ID)
			}
			if !validAction(r.Action) {
				return nil, fmt.Errorf("%s: recipe %q has unknown action %q", f, r.ID, r.Action)
			}
		}
		b.Recipes = append(b.Recipes, doc.Recipes...)
	}
	return b, nil
}

func validAction(a string) bool {
	for _, x := range Actions {
		if x.ID == a {
			return true
		}
	}
	return false
}

func in(list []string, v string) bool { return len(list) == 0 || slices.Contains(list, v) }

func (m match) ok(f policy.Finding) bool {
	a := f.Asset
	if !in(m.Source, string(a.Source)) || !in(m.Usage, string(a.Usage)) || !in(m.Status, string(f.Classification.Status)) ||
		!in(m.Algorithm, a.Algorithm) {
		return false
	}
	if len(m.Family) > 0 && !slices.Contains(m.Family, asset.Family(a.Algorithm)) {
		return false
	}
	if len(m.LocationPrefix) > 0 && !slices.ContainsFunc(m.LocationPrefix, func(p string) bool { return strings.HasPrefix(a.Location, p) }) {
		return false
	}
	for k, want := range m.Attr {
		got, present := a.Attributes[k]
		if !present || got == "" {
			return false
		}
		if len(want) == 1 && want[0] == "*" {
			continue
		}
		if !slices.Contains(want, got) {
			return false
		}
	}
	return true
}

// For returns the fix for a finding. Every finding gets one: generic recipes
// cover all statuses.
func (b *Book) For(f policy.Finding) *policy.Fix {
	for _, r := range b.Recipes {
		if r.Match.ok(f) {
			return &policy.Fix{
				RecipeID: r.ID, Action: r.Action, Title: fill(r.Title, f),
				Steps: fillAll(r.Steps, f), References: r.References,
			}
		}
	}
	return &policy.Fix{RecipeID: "manual-review", Action: ActionUpgrade, Title: "Manual review",
		Steps: []string{"No recipe matches this finding. Review " + f.Asset.Location + " manually."}}
}

func fillAll(steps []string, f policy.Finding) []string {
	out := make([]string, len(steps))
	for i, s := range steps {
		out[i] = fill(s, f)
	}
	return out
}

func fill(s string, f policy.Finding) string {
	a := f.Asset
	repl := []string{"{location}", a.Location, "{algorithm}", a.Algorithm}
	for k, v := range a.Attributes {
		repl = append(repl, "{"+k+"}", v)
	}
	if v, ok := a.Attributes["pq_groups_supported"]; ok {
		repl = append(repl, "{pq_groups}", strings.ReplaceAll(v, ",", ", "))
	}
	return unfilled.ReplaceAllString(strings.NewReplacer(repl...).Replace(s), "(not observed)")
}

var unfilled = regexp.MustCompile(`\{[a-z_]+\}`)
