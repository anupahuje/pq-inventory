// Package config reads pq-inventory.yaml, the file a team commits so that
// everyone runs the same scan.
package config

import (
	"fmt"
	"os"
	"path"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

// DefaultFile is read automatically when present in the working directory.
const DefaultFile = "pq-inventory.yaml"

// OwnerRule assigns an owner and tags to assets whose location matches.
// Match is a glob (path.Match syntax) or, if it has no glob characters, a
// substring of the location.
type OwnerRule struct {
	Match string   `yaml:"match"`
	Owner string   `yaml:"owner,omitempty"`
	Tags  []string `yaml:"tags,omitempty"`
}

// Config is the content of pq-inventory.yaml. Flags override it.
type Config struct {
	Domains  []string    `yaml:"domains,omitempty"`
	Repo     string      `yaml:"repo,omitempty"`
	GitHub   string      `yaml:"github,omitempty"`
	GCP      string      `yaml:"gcp,omitempty"`
	Profile  string      `yaml:"profile,omitempty"`
	Output   string      `yaml:"output,omitempty"`
	Formats  []string    `yaml:"formats,omitempty"`
	FailOn   string      `yaml:"fail_on,omitempty"`
	Baseline string      `yaml:"baseline,omitempty"`
	SSH      *bool       `yaml:"ssh,omitempty"`
	JWKS     *bool       `yaml:"jwks,omitempty"`
	Exclude  []string    `yaml:"exclude,omitempty"`
	Owners   []OwnerRule `yaml:"owners,omitempty"`
}

// Load reads a config file. A missing default file is not an error.
func Load(file string, explicit bool) (*Config, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		if os.IsNotExist(err) && !explicit {
			return &Config{}, nil
		}
		return nil, err
	}
	var c Config
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	for _, o := range c.Owners {
		for _, t := range o.Tags {
			switch t {
			case asset.TagCritical, asset.TagLongLivedData, asset.TagWidelyDependedOn:
			default:
				return nil, fmt.Errorf("%s: unknown tag %q (use critical, long-lived-data, widely-depended-on)", file, t)
			}
		}
	}
	return &c, nil
}

func (r OwnerRule) matches(loc string) bool {
	if strings.ContainsAny(r.Match, "*?[") {
		ok, _ := path.Match(r.Match, loc)
		return ok
	}
	return strings.Contains(loc, r.Match)
}

// Apply sets owners and tags. Every matching rule contributes tags; the
// first matching rule with an owner sets the owner.
func (c *Config) Apply(assets []asset.CryptoAsset) {
	for i := range assets {
		a := &assets[i]
		for _, r := range c.Owners {
			if !r.matches(a.Location) && !r.matches(a.Attributes["seen_on"]) {
				continue
			}
			if a.Owner == "" && r.Owner != "" {
				a.Owner = r.Owner
			}
			for _, t := range r.Tags {
				if !contains(a.Tags, t) {
					a.Tags = append(a.Tags, t)
				}
			}
		}
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// Template is what `pq-inventory init` writes.
const Template = `# pq-inventory configuration. Commit this file so your team runs the same scan.
# Every input is optional. Flags on the command line override these values.

# Endpoints to probe with no credentials: TLS on 443, SSH on 22, OIDC/JWKS.
# Use host:port for TLS on another port, ssh://host:port for SSH only.
domains:
%s
# Local repository to scan for crypto usage and key material.
# repo: .

# GitHub organization (uses GITHUB_TOKEN or your gh login, read-only).
# github: my-org

# GCP project (uses your gcloud application-default credentials, read-only).
# gcp: my-project

# Policy profile: interim-2026-12 (default), cnsa-2.0, nist-ir-8547, or a path to your own YAML.
profile: interim-2026-12

# Where reports go, and which formats to write.
output: pq-report
formats: [md, json]   # also: sarif, cbom

# CI: exit non-zero when a finding at or above this severity is not in the baseline.
# fail_on: high
# baseline: pq-baseline.json

# Paths to skip in the repo scan (test fixtures, vendored code).
exclude:
  - "**/testdata/**"
  - "**/node_modules/**"
  - "vendor/**"

# Owners and priority tags. Tags raise priority: critical, long-lived-data,
# widely-depended-on (NSA PP-26-4956 p.1). match is a substring or glob of the location.
owners:
  # - match: "api."
  #   owner: platform-team
  #   tags: [critical, widely-depended-on]
`

// Render fills the template with initial domains.
func Render(domains []string) string {
	var b strings.Builder
	if len(domains) == 0 {
		b.WriteString("  # - example.com\n")
	}
	for _, d := range domains {
		fmt.Fprintf(&b, "  - %s\n", d)
	}
	return fmt.Sprintf(Template, b.String())
}
