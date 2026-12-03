// Package report renders findings. Every reporter reads the same Report.
package report

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
	"github.com/mvdmanish4/pq-inventory/internal/collect/external"
	"github.com/mvdmanish4/pq-inventory/internal/fix"
	"github.com/mvdmanish4/pq-inventory/internal/policy"
)

// Applicability is stated in every report: the advisory targets National
// Security Systems, and applying it elsewhere is a choice.
const Applicability = "The interim-2026-12 and cnsa-2.0 profiles follow NSA advisory PP-26-4956, which is written for National Security Systems, the Department of War and the Defense Industrial Base. Applying it to other organizations is a choice. Use the nist-ir-8547 profile for the conventional NIST timeline."

// ProfileInfo summarizes the profile used.
type ProfileInfo struct {
	Name        string `json:"name"`
	Version     int    `json:"version"`
	Title       string `json:"title"`
	Description string `json:"description"`
}

// Summary holds counts for the verdict.
type Summary struct {
	Assets            int            `json:"assets"`
	ByStatus          map[string]int `json:"by_status"`
	BySeverity        map[string]int `json:"by_severity"`
	TLSEndpoints      int            `json:"tls_endpoints"`
	TLSPQNegotiated   int            `json:"tls_pq_negotiated"`
	TLSPQNotPreferred int            `json:"tls_pq_supported_not_negotiated"`
}

// Report is the full record of one run.
type Report struct {
	Tool          string            `json:"tool"`
	Version       string            `json:"version"`
	GeneratedAt   time.Time         `json:"generated_at"`
	Duration      string            `json:"duration"`
	Profile       ProfileInfo       `json:"profile"`
	Applicability string            `json:"applicability"`
	Inputs        map[string]string `json:"inputs"`
	Summary       Summary           `json:"summary"`
	Findings      []policy.Finding  `json:"findings"`
	Notes         []external.Note   `json:"notes,omitempty"`
	// TLS judges each TLS server and load balancer against NSA PP-26-4956
	// action 2 (TLS 1.3 with approved crypto profiles).
	TLS []TLSEndpoint `json:"tls,omitempty"`
}

// Build assembles a report and scrubs anything that looks like secret
// material, as a last line of defence behind the collectors.
func Build(version string, p *policy.Profile, inputs map[string]string, findings []policy.Finding, notes []external.Note, dur time.Duration) *Report {
	r := &Report{
		Tool: "pq-inventory", Version: version, GeneratedAt: time.Now().UTC(), Duration: dur.Round(time.Millisecond).String(),
		Profile:       ProfileInfo{Name: p.Name, Version: p.Version, Title: p.Title, Description: strings.TrimSpace(p.Description)},
		Applicability: Applicability, Inputs: inputs, Findings: findings, Notes: notes,
	}
	r.Summary = summarize(findings)
	r.TLS = BuildTLS(findings)
	Scrub(r)
	return r
}

func summarize(fs []policy.Finding) Summary {
	s := Summary{Assets: len(fs), ByStatus: map[string]int{}, BySeverity: map[string]int{}}
	for _, f := range fs {
		s.ByStatus[string(f.Classification.Status)]++
		s.BySeverity[string(f.Severity)]++
		a := f.Asset
		if a.Source == asset.SourceExternal && a.Usage == asset.UsageKeyExchange && a.Attributes["role"] == "negotiated" && !strings.HasPrefix(a.Location, "ssh://") {
			s.TLSEndpoints++
			if f.Classification.Status == policy.StatusPQReady {
				s.TLSPQNegotiated++
			}
			if a.Attributes["pq_supported_not_negotiated"] == "true" {
				s.TLSPQNotPreferred++
			}
		}
	}
	return s
}

var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`),
	regexp.MustCompile(`(?s)-----BEGIN OPENSSH PRIVATE KEY-----.*?(-----END OPENSSH PRIVATE KEY-----|$)`),
	regexp.MustCompile(`"private_key"\s*:\s*"[^"]*"`),
}

func scrubString(s string) string {
	for _, re := range secretPatterns {
		s = re.ReplaceAllString(s, "[REDACTED PRIVATE KEY]")
	}
	return s
}

// Scrub removes private key material from every free-text field.
func Scrub(r *Report) {
	for i := range r.Findings {
		a := &r.Findings[i].Asset
		a.Location = scrubString(a.Location)
		a.Evidence.Observed = scrubString(a.Evidence.Observed)
		for k, v := range a.Attributes {
			a.Attributes[k] = scrubString(v)
		}
	}
	for i := range r.Notes {
		r.Notes[i].Detail = scrubString(r.Notes[i].Detail)
	}
}

// Verdict is the one-paragraph answer at the top of every report.
func (r *Report) Verdict() string {
	s := r.Summary
	bad := s.ByStatus["at-risk"] + s.ByStatus["legacy"]
	var b strings.Builder
	fmt.Fprintf(&b, "Found %d public-key cryptography %s. %d must be replaced under the %s profile, %d can stay for now, and %d %s post-quantum ready.",
		s.Assets, plural(s.Assets, "use", "uses"), bad, r.Profile.Name, s.ByStatus["stopgap"],
		s.ByStatus["pq-ready"], isAre(s.ByStatus["pq-ready"]))
	if s.TLSEndpoints > 0 {
		fmt.Fprintf(&b, " %d of %d TLS %s %s post-quantum key exchange", s.TLSPQNegotiated, s.TLSEndpoints, plural(s.TLSEndpoints, "endpoint", "endpoints"), plural(s.TLSPQNegotiated, "negotiates", "negotiate"))
		if s.TLSPQNotPreferred > 0 {
			fmt.Fprintf(&b, "; %d more support it but choose classical", s.TLSPQNotPreferred)
		}
		b.WriteString(".")
	}
	return b.String()
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func isAre(n int) string { return plural(n, "is", "are") }

// ByAction groups actionable findings by fix action, in report order.
func (r *Report) ByAction() []ActionGroup {
	groups := map[string][]policy.Finding{}
	for _, f := range r.Findings {
		act := fix.ActionUpgrade
		if f.Fix != nil {
			act = f.Fix.Action
		}
		groups[act] = append(groups[act], f)
	}
	var out []ActionGroup
	for _, a := range fix.Actions {
		if len(groups[a.ID]) > 0 {
			out = append(out, ActionGroup{ID: a.ID, Title: a.Title, Findings: groups[a.ID]})
		}
	}
	return out
}

// ActionGroup is a set of findings sharing an action category.
type ActionGroup struct {
	ID       string
	Title    string
	Findings []policy.Finding
}

// TopFixes returns distinct fixes for the highest-ranked actionable findings.
func (r *Report) TopFixes(n int) []policy.Finding {
	seen := map[string]bool{}
	var out []policy.Finding
	for _, f := range r.Findings {
		if f.Fix == nil || f.Fix.Action == fix.ActionNone || f.Score == 0 {
			continue
		}
		if seen[f.Fix.Title] {
			continue
		}
		seen[f.Fix.Title] = true
		out = append(out, f)
		if len(out) == n {
			break
		}
	}
	return out
}

func sortedKeys(m map[string]string) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}

// RiskCounts counts findings per risk level, in display order.
func (r *Report) RiskCounts() []RiskCount {
	out := []RiskCount{{Label: "Critical"}, {Label: "High"}, {Label: "Medium"}, {Label: "Post-quantum ready"}}
	for _, f := range r.Findings {
		l := policy.RiskLabel(f.Tier)
		for i := range out {
			if out[i].Label == l {
				out[i].Count++
			}
		}
	}
	return out
}

// RiskCount is one risk level and how many findings have it.
type RiskCount struct {
	Label string
	Count int
}
