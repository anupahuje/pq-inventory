package policy

import (
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

// Severity buckets a finding's score for CI gating and SARIF levels.
type Severity string

const (
	SeverityNone     Severity = "none"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

var severityOrder = map[Severity]int{SeverityNone: 0, SeverityLow: 1, SeverityMedium: 2, SeverityHigh: 3, SeverityCritical: 4}

// ParseSeverity validates a severity name.
func ParseSeverity(s string) (Severity, error) {
	sev := Severity(s)
	if _, ok := severityOrder[sev]; !ok {
		return "", fmt.Errorf("unknown severity %q (use low, medium, high, critical)", s)
	}
	return sev, nil
}

// AtLeast reports whether s is at or above min.
func (s Severity) AtLeast(min Severity) bool { return severityOrder[s] >= severityOrder[min] }

// Fix is the concrete remediation for a finding.
type Fix struct {
	RecipeID   string   `json:"recipe_id"`
	Action     string   `json:"action"`
	Title      string   `json:"title"`
	Steps      []string `json:"steps"`
	References []string `json:"references,omitempty"`
}

// Finding is an asset with its classification, priority and fix.
type Finding struct {
	Rank int `json:"rank"`
	// Tier orders findings the way NSA PP-26-4956 p.1 says to prioritize:
	// 1 flagged (not approved and at least one factor), 2 not approved with
	// no factor, 3 stopgap, 4 unknown, 5 post-quantum ready.
	Tier int `json:"tier"`
	// Flagged is Tier 1.
	Flagged bool `json:"flagged"`
	// Factors are the advisory's prioritization factors that apply.
	Factors        []Factor          `json:"factors,omitempty"`
	Score          int               `json:"score"`
	Severity       Severity          `json:"severity"`
	Classification Classification    `json:"classification"`
	Asset          asset.CryptoAsset `json:"asset"`
	Fix            *Fix              `json:"fix,omitempty"`
}

var statusWeight = map[Status]float64{
	StatusLegacy:  1.0,
	StatusAtRisk:  0.85,
	StatusUnknown: 0.4,
	StatusStopgap: 0.35,
	StatusPQReady: 0,
}

var exposureWeight = map[asset.Exposure]float64{
	asset.ExposureInternet: 1.0,
	asset.ExposureUnknown:  0.75,
	asset.ExposureInternal: 0.6,
}

// Confidentiality of traffic (harvest now, decrypt later) and long-lived
// signing keys rank highest.
var usageWeight = map[asset.Usage]float64{
	asset.UsageKeyExchange:  1.0,
	asset.UsageKeyWrap:      0.95,
	asset.UsageTokenSigning: 0.9,
	asset.UsageCertificate:  0.85,
	asset.UsageSignature:    0.85,
	asset.UsageHostKey:      0.75,
	asset.UsageCodeSigning:  0.9,
	asset.UsageProtocol:     0.7,
}

var confidenceWeight = map[asset.Confidence]float64{
	asset.ConfidenceHigh:   1.0,
	asset.ConfidenceMedium: 0.85,
	asset.ConfidenceLow:    0.6,
}

func weight(m map[asset.Usage]float64, k asset.Usage) float64 {
	if v, ok := m[k]; ok {
		return v
	}
	return 0.8
}

// tagBoost raises priority for systems the advisory says to flag first:
// mission critical, long-lived data, widely depended on (PP-26-4956 p.1).
func tagBoost(tags []string) float64 {
	b := 1.0
	for _, t := range tags {
		switch t {
		case asset.TagCritical, asset.TagLongLivedData, asset.TagWidelyDependedOn:
			b += 0.1
		}
	}
	return b
}

// fallbackFactor lowers options a server accepts but does not choose for a
// current client (older clients' fallback), so they rank below what modern
// clients actually get.
func fallbackFactor(a asset.CryptoAsset) float64 {
	switch a.Attributes["role"] {
	case "accepted", "classical-fallback", "accepted-not-preferred":
		return 0.6
	}
	return 1
}

// Score is status x exposure x usage x confidence x tags x fallback, scaled to 0..100.
func Score(c Classification, a asset.CryptoAsset) int {
	e, ok := exposureWeight[a.Exposure]
	if !ok {
		e = 0.75
	}
	conf, ok := confidenceWeight[a.Confidence]
	if !ok {
		conf = 0.85
	}
	return int(math.Min(100, math.Round(100*statusWeight[c.Status]*e*weight(usageWeight, a.Usage)*conf*tagBoost(a.Tags)*fallbackFactor(a))))
}

// SeverityFor buckets a score.
func SeverityFor(score int) Severity {
	switch {
	case score >= 70:
		return SeverityCritical
	case score >= 50:
		return SeverityHigh
	case score >= 25:
		return SeverityMedium
	case score > 0:
		return SeverityLow
	}
	return SeverityNone
}

// Evaluate classifies and ranks assets. Duplicate asset IDs are merged.
// fixer may be nil.
// Factor names, from NSA PP-26-4956 p.1.
const (
	FactorInternetFacing   = "internet-facing"
	FactorLongLivedData    = "long-lived-data"
	FactorMissionCritical  = "mission-critical"
	FactorWidelyDependedOn = "widely-depended-on"
)

// Factor is one prioritization factor and where it came from.
type Factor struct {
	Name     string `json:"name"`
	Source   string `json:"source"`
	Inferred bool   `json:"inferred,omitempty"`
}

// FactorsOf returns the advisory factors that apply to an asset.
func FactorsOf(a asset.CryptoAsset) []Factor {
	var out []Factor
	if a.Exposure == asset.ExposureInternet {
		src := a.Attributes["exposure_source"]
		if src == "" {
			src = "reachable from the internet"
		}
		out = append(out, Factor{Name: FactorInternetFacing, Source: src})
	}
	for _, m := range []struct{ tag, name string }{
		{asset.TagLongLivedData, FactorLongLivedData},
		{asset.TagCritical, FactorMissionCritical},
		{asset.TagWidelyDependedOn, FactorWidelyDependedOn},
	} {
		for _, t := range a.Tags {
			if t != m.tag {
				continue
			}
			src := a.TagSources[t]
			if src == "" {
				src = "config"
			}
			out = append(out, Factor{Name: m.name, Source: src, Inferred: strings.HasPrefix(src, "inferred")})
		}
	}
	return out
}

// TierOf places a finding in the advisory's order.
func TierOf(status Status, factors []Factor) int {
	switch status {
	case StatusLegacy, StatusAtRisk:
		if len(factors) > 0 {
			return 1
		}
		return 2
	case StatusStopgap:
		return 3
	case StatusUnknown:
		return 4
	}
	return 5
}

var statusOrder = map[Status]int{StatusLegacy: 0, StatusAtRisk: 1, StatusUnknown: 2, StatusStopgap: 3, StatusPQReady: 4}

var confOrder = map[asset.Confidence]int{asset.ConfidenceHigh: 0, asset.ConfidenceMedium: 1, asset.ConfidenceLow: 2}

// Evaluate classifies, scores and ranks assets. Order: tier, then the number
// of factors, then status, then confidence, then score.
func Evaluate(p *Profile, assets []asset.CryptoAsset, fixer func(Finding) *Fix) []Finding {
	seen := map[string]bool{}
	var out []Finding
	for _, a := range assets {
		if a.ID == "" {
			a.Finalize()
		}
		if seen[a.ID] {
			continue
		}
		seen[a.ID] = true
		c := p.Classify(a)
		s := Score(c, a)
		fs := FactorsOf(a)
		tier := TierOf(c.Status, fs)
		f := Finding{Tier: tier, Flagged: tier == 1, Factors: fs, Score: s, Severity: SeverityFor(s), Classification: c, Asset: a}
		if fixer != nil {
			f.Fix = fixer(f)
		}
		out = append(out, f)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Tier != b.Tier {
			return a.Tier < b.Tier
		}
		if len(a.Factors) != len(b.Factors) {
			return len(a.Factors) > len(b.Factors)
		}
		if statusOrder[a.Classification.Status] != statusOrder[b.Classification.Status] {
			return statusOrder[a.Classification.Status] < statusOrder[b.Classification.Status]
		}
		if confOrder[a.Asset.Confidence] != confOrder[b.Asset.Confidence] {
			return confOrder[a.Asset.Confidence] < confOrder[b.Asset.Confidence]
		}
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		if out[i].Asset.Location != out[j].Asset.Location {
			return out[i].Asset.Location < out[j].Asset.Location
		}
		return out[i].Asset.Algorithm < out[j].Asset.Algorithm
	})
	for i := range out {
		out[i].Rank = i + 1
	}
	return out
}

// RiskLabel names the risk level a tier maps to, as people read it.
func RiskLabel(tier int) string {
	switch tier {
	case 1:
		return "Critical"
	case 2:
		return "High"
	case 3, 4:
		return "Medium"
	}
	return "Post-quantum ready"
}

// Label says what to do about a status, as people read it.
func (s Status) Label() string {
	switch s {
	case StatusLegacy:
		return "Replace now: weak even today"
	case StatusAtRisk:
		return "Replace: a quantum computer breaks it"
	case StatusStopgap:
		return "Keep for now"
	case StatusPQReady:
		return "No action: quantum-safe"
	}
	return "Manual review"
}
