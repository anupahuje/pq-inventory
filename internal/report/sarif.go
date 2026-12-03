package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/mvdmanish4/pq-inventory/internal/policy"
)

// SARIF 2.1.0 for GitHub code scanning. Only findings with a severity above
// "none" are results. Findings without a file location point at the config
// file and carry the real location as a logical location.

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	ShortDescription sarifText      `json:"shortDescription"`
	FullDescription  sarifText      `json:"fullDescription"`
	Help             sarifText      `json:"help"`
	Properties       map[string]any `json:"properties,omitempty"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation *sarifPhysical `json:"physicalLocation,omitempty"`
	LogicalLocations []sarifLogical `json:"logicalLocations,omitempty"`
}

type sarifPhysical struct {
	ArtifactLocation struct {
		URI string `json:"uri"`
	} `json:"artifactLocation"`
	Region struct {
		StartLine int `json:"startLine"`
	} `json:"region"`
}

type sarifLogical struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

func sarifLevel(s policy.Severity) string {
	switch s {
	case policy.SeverityCritical, policy.SeverityHigh:
		return "error"
	case policy.SeverityMedium:
		return "warning"
	}
	return "note"
}

// WriteSARIF writes SARIF 2.1.0.
func WriteSARIF(w io.Writer, r *Report) error {
	rules := map[string]sarifRule{}
	var results []sarifResult
	for _, f := range r.Findings {
		if f.Severity == policy.SeverityNone {
			continue
		}
		c := f.Classification
		ruleID := r.Profile.Name + "/" + c.RuleID
		if c.RuleID == "" {
			ruleID = r.Profile.Name + "/unknown"
		}
		if _, ok := rules[ruleID]; !ok {
			desc := fmt.Sprintf("%s under %s, based on %s: %s", c.Status, r.Profile.Name, c.Basis, c.Source)
			if c.Rationale != "" {
				desc += fmt.Sprintf(" Why (%s): %s %s", c.RationaleBasis, c.Rationale, c.RationaleSource)
			}
			rules[ruleID] = sarifRule{
				ID: ruleID, Name: strings.ReplaceAll(c.RuleID, "-", "_"),
				ShortDescription: sarifText{fmt.Sprintf("Public-key cryptography classified %s (%s)", c.Status, c.Basis)},
				FullDescription:  sarifText{desc},
				Help:             sarifText{strings.TrimSpace(c.Note + " " + desc)},
				Properties:       map[string]any{"tags": []string{"cryptography", "post-quantum", string(c.Status)}, "basis": string(c.Basis)},
			}
		}
		a := f.Asset
		loc := sarifLocation{LogicalLocations: []sarifLogical{{Name: a.Location, Kind: "resource"}}}
		phys := &sarifPhysical{}
		if a.Path != "" {
			phys.ArtifactLocation.URI = a.Path
			phys.Region.StartLine = max(1, a.Line)
		} else {
			phys.ArtifactLocation.URI = "pq-inventory.yaml"
			phys.Region.StartLine = 1
		}
		loc.PhysicalLocation = phys
		msg := fmt.Sprintf("%s (%s) at %s is %s. %s", a.Algorithm, a.Usage, a.Location, c.Status, a.Evidence.Observed)
		if f.Fix != nil {
			msg += " Fix: " + f.Fix.Title + "."
		}
		props := map[string]any{"status": string(c.Status), "basis": string(c.Basis), "score": f.Score, "source": string(a.Source)}
		if c.RationaleBasis != "" {
			props["rationale_basis"] = string(c.RationaleBasis)
		}
		results = append(results, sarifResult{
			RuleID: ruleID, Level: sarifLevel(f.Severity), Message: sarifText{msg},
			Locations:           []sarifLocation{loc},
			PartialFingerprints: map[string]string{"pqInventoryAsset/v1": a.ID},
			Properties:          props,
		})
	}
	ruleList := []sarifRule{}
	for _, r := range rules {
		ruleList = append(ruleList, r)
	}
	sort.Slice(ruleList, func(i, j int) bool { return ruleList[i].ID < ruleList[j].ID })
	if results == nil {
		results = []sarifResult{}
	}
	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{Name: "pq-inventory", Version: r.Version,
				InformationURI: "https://github.com/mvdmanish4/pq-inventory", Rules: ruleList}},
			Results: results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}
