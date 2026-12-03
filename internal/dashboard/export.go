package dashboard

import (
	"net/url"
	"strings"

	"github.com/mvdmanish4/pq-inventory/internal/policy"
	"github.com/mvdmanish4/pq-inventory/internal/report"
)

// This file exposes the dashboard's vocabulary and redaction to other
// readers of the inventory (the MCP server), so that a coding agent sees
// the same risk levels, "What to do" and "Who fixes it" as a person on
// the dashboard, and never anything the dashboard would hide.

// Item is one finding as the dashboard shows it, redacted.
type Item struct {
	ID          string            `json:"id"`
	Rank        int               `json:"rank"`
	Risk        string            `json:"risk"`         // Critical, High, Medium, Post-quantum ready
	RiskID      string            `json:"risk_id"`      // critical, high, medium, ready
	WhatToDo    string            `json:"what_to_do"`   // Replace now, Replace, Keep for now, Manual review, No action
	Why         string            `json:"why"`          // the reason after the label, e.g. "weak even today"
	Status      string            `json:"status"`       // legacy, at-risk, stopgap, unknown, pq-ready
	WhoFixesIt  string            `json:"who_fixes_it"` // you or provider
	Provider    string            `json:"provider,omitempty"`
	Title       string            `json:"title"`
	Algorithm   string            `json:"algorithm"`
	KeyBits     int               `json:"key_bits,omitempty"`
	Usage       string            `json:"usage,omitempty"`
	System      string            `json:"system"`
	Source      string            `json:"source"`
	Location    string            `json:"location"`
	Path        string            `json:"path,omitempty"`
	Line        int               `json:"line,omitempty"`
	Exposure    string            `json:"exposure,omitempty"`
	Product     string            `json:"product,omitempty"`
	Version     string            `json:"version,omitempty"`
	Owner       string            `json:"owner,omitempty"`
	Tags        []string          `json:"tags,omitempty"`
	Factors     []string          `json:"factors,omitempty"`
	Policy      *ItemPolicy       `json:"policy,omitempty"`
	Fix         *policy.Fix       `json:"fix,omitempty"`
	Evidence    string            `json:"evidence,omitempty"`
	ObservedAt  string            `json:"observed_at,omitempty"`
	Fingerprint string            `json:"fingerprint,omitempty"`
	Attributes  map[string]string `json:"attributes,omitempty"`
	URL         string            `json:"dashboard_path"`
}

// ItemPolicy is the rule that decided a finding and where it comes from.
type ItemPolicy struct {
	RuleID          string `json:"rule_id,omitempty"`
	Rule            string `json:"rule,omitempty"`
	Basis           string `json:"basis,omitempty"` // guidance or inference
	Source          string `json:"source,omitempty"`
	Note            string `json:"note,omitempty"`
	Rationale       string `json:"rationale,omitempty"`
	RationaleBasis  string `json:"rationale_basis,omitempty"`
	RationaleSource string `json:"rationale_source,omitempty"`
}

// WhatToDo splits a status label into the short "What to do" and the reason.
func WhatToDo(s policy.Status) (string, string) {
	label, why, _ := strings.Cut(s.Label(), ":")
	return strings.TrimSpace(label), strings.TrimSpace(why)
}

// ItemOf converts a finding, redacting free text exactly as the dashboard
// does. detail adds the evidence, attributes and fingerprint.
func ItemOf(f policy.Finding, detail bool) Item {
	v := viewOf(f)
	a := sanitizeFinding(f).Asset
	it := Item{
		ID: v.ID, Rank: v.Rank, Risk: v.TierName, RiskID: v.Risk, Status: v.Status,
		WhoFixesIt: v.FixedBy, Provider: v.Provider, Title: v.Title, Algorithm: v.Algorithm, KeyBits: a.KeyBits,
		Usage: v.Usage, System: v.SystemLabel, Source: v.Source, Location: v.Location, Path: a.Path, Line: a.Line,
		Exposure: v.Exposure, Product: v.Product, Version: v.Version, Owner: v.Owner, Tags: v.Tags,
		URL: "/findings/" + url.PathEscape(a.ID),
	}
	it.WhatToDo, it.Why = WhatToDo(f.Classification.Status)
	for _, fc := range f.Factors {
		it.Factors = append(it.Factors, factorLabel(fc.Name))
	}
	c := v.C
	if c.RuleID != "" || c.Source != "" || c.Note != "" {
		it.Policy = &ItemPolicy{RuleID: c.RuleID, Rule: c.RuleTitle, Basis: string(c.Basis), Source: c.Source, Note: c.Note,
			Rationale: c.Rationale, RationaleBasis: string(c.RationaleBasis), RationaleSource: c.RationaleSource}
	}
	if f.Fix != nil {
		fx := *f.Fix
		fx.Title, fx.Steps = redact(fx.Title), append([]string(nil), fx.Steps...)
		for i := range fx.Steps {
			fx.Steps[i] = redact(fx.Steps[i])
		}
		it.Fix = &fx
	}
	if detail {
		it.Evidence, it.ObservedAt, it.Fingerprint = v.Observed, v.ObservedAt, v.Fingerprint
		if len(a.Attributes) > 0 {
			it.Attributes = a.Attributes
		}
	}
	return it
}

// Filter selects findings the way the Findings page does. Every field is
// optional; values are the ones the dashboard's filters use.
type Filter struct {
	Risk, WhatToDo, WhoFixesIt, System, Source, Exposure, Rule, Repo, Query string
}

// whatToDoStatus maps a "What to do" label (or a status id) to a status.
func whatToDoStatus(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "replace now", "legacy":
		return string(policy.StatusLegacy)
	case "replace", "at-risk":
		return string(policy.StatusAtRisk)
	case "keep for now", "stopgap":
		return string(policy.StatusStopgap)
	case "manual review", "unknown":
		return string(policy.StatusUnknown)
	case "no action", "pq-ready", "ready":
		return string(policy.StatusPQReady)
	case "not-approved", "replace now or later":
		return "not-approved"
	}
	return s
}

func riskID(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "post-quantum ready" || s == "pq-ready" {
		return "ready"
	}
	return s
}

func systemID(s string) string {
	s = strings.TrimSpace(s)
	for _, o := range systems {
		if strings.EqualFold(o.Label, s) {
			return o.Value
		}
	}
	return strings.ToLower(s)
}

// Select returns the findings in r that match f, in rank order.
func Select(r *report.Report, f Filter) []policy.Finding {
	if r == nil {
		return nil
	}
	flt := filter{Risk: riskID(f.Risk), Status: whatToDoStatus(f.WhatToDo), FixedBy: strings.ToLower(strings.TrimSpace(f.WhoFixesIt)),
		System: systemID(f.System), Source: strings.ToLower(strings.TrimSpace(f.Source)),
		Exposure: strings.ToLower(strings.TrimSpace(f.Exposure)), Rule: strings.TrimSpace(f.Rule), Q: strings.TrimSpace(f.Query)}
	repo := strings.ToLower(strings.Trim(strings.TrimSpace(f.Repo), "/"))
	var out []policy.Finding
	for _, fd := range r.Findings {
		if !flt.match(viewOf(fd)) {
			continue
		}
		if repo != "" && !inRepo(fd.Asset.Location, repo) {
			continue
		}
		out = append(out, fd)
	}
	return out
}

// inRepo matches "github:owner/name/..." locations by "owner/name" or "name".
func inRepo(loc, repo string) bool {
	loc = strings.ToLower(loc)
	rest, ok := strings.CutPrefix(loc, "github:")
	if !ok {
		return strings.Contains(loc, repo)
	}
	if strings.Contains(repo, "/") {
		return rest == repo || strings.HasPrefix(rest, repo+"/")
	}
	_, after, _ := strings.Cut(rest, "/")
	return after == repo || strings.HasPrefix(after, repo+"/")
}

// Rule is one rule of the profile with how many findings it decided.
type Rule struct {
	ID              string `json:"id"`
	Title           string `json:"title"`
	Matches         string `json:"matches"`
	WhatToDo        string `json:"what_to_do"`
	Basis           string `json:"basis"`
	Source          string `json:"source,omitempty"`
	Note            string `json:"note,omitempty"`
	Rationale       string `json:"rationale,omitempty"`
	RationaleBasis  string `json:"rationale_basis,omitempty"`
	RationaleSource string `json:"rationale_source,omitempty"`
	Findings        int    `json:"findings"`
}

// Policies describes the profile the latest run used, as the Policies page does.
type Policies struct {
	Profile     string   `json:"profile"`
	Title       string   `json:"title"`
	Description string   `json:"description,omitempty"`
	BasedOn     string   `json:"based_on,omitempty"`
	BasedOnURL  string   `json:"based_on_url,omitempty"`
	Rules       []Rule   `json:"rules"`
	Unmatched   int      `json:"findings_no_rule_matched"`
	Others      []string `json:"other_profiles,omitempty"`
}

// PoliciesOf loads the profile r was built with (the default before any run).
func PoliciesOf(r *report.Report) (Policies, error) {
	name := policy.DefaultProfile
	if r != nil && r.Profile.Name != "" {
		name = r.Profile.Name
	}
	p, err := policy.Load(name)
	if err != nil {
		return Policies{}, err
	}
	v := buildPolicies(p, r)
	out := Policies{Profile: v.Name, Title: v.Title, Description: strings.TrimSpace(v.Description), BasedOn: v.BasedOn,
		BasedOnURL: v.BasedOnURL, Unmatched: v.Unmatched, Rules: []Rule{}}
	for _, ru := range p.Rules {
		w, _ := WhatToDo(ru.Status)
		out.Rules = append(out.Rules, Rule{ID: ru.ID, Title: ru.Title, Matches: describeMatch(ru.Match), WhatToDo: w,
			Basis: string(ru.Basis), Source: ru.Source, Note: strings.TrimSpace(ru.Note), Rationale: strings.TrimSpace(ru.Rationale),
			RationaleBasis: string(ru.RationaleBasis), RationaleSource: ru.RationaleSource})
	}
	for i := range out.Rules {
		out.Rules[i].Findings = v.Rules[i].Count
	}
	for _, o := range v.Others {
		out.Others = append(out.Others, o.Name)
	}
	return out, nil
}

// Redact hides secret-looking values in free text, as the dashboard does.
func Redact(s string) string { return redact(s) }
