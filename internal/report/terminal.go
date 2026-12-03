package report

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/mvdmanish4/pq-inventory/internal/policy"
)

// WriteSummary prints the short answer to a terminal.
func WriteSummary(w io.Writer, r *Report, files []string) {
	fmt.Fprintf(w, "pq-inventory %s · profile %s · %s\n\n", r.Version, r.Profile.Name, r.Duration)
	fmt.Fprintln(w, r.Verdict())
	fmt.Fprint(w, " ")
	for i, c := range r.RiskCounts() {
		if i > 0 {
			fmt.Fprint(w, " ·")
		}
		fmt.Fprintf(w, " %s %d", c.Label, c.Count)
	}
	fmt.Fprintln(w)
	if top := r.TopFixes(3); len(top) > 0 {
		fmt.Fprintln(w, "\nStart here:")
		for i, f := range top {
			fmt.Fprintf(w, "  %d. [%s] %s\n     %s\n", i+1, policy.RiskLabel(f.Tier), f.Fix.Title, f.Asset.Location)
		}
	}
	if len(r.Notes) > 0 {
		fmt.Fprintf(w, "\n%d probes returned nothing (see the report).\n", len(r.Notes))
	}
	if len(files) > 0 {
		fmt.Fprintln(w, "\nReports:")
		for _, f := range files {
			fmt.Fprintf(w, "  %s\n", f)
		}
	}
}

// LoadBaseline reads finding IDs from a previous inventory.json.
func LoadBaseline(path string) (map[string]bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var prev struct {
		Findings []struct {
			Asset struct {
				ID string `json:"id"`
			} `json:"asset"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(data, &prev); err != nil {
		return nil, fmt.Errorf("baseline %s: %w", path, err)
	}
	ids := map[string]bool{}
	for _, f := range prev.Findings {
		ids[f.Asset.ID] = true
	}
	return ids, nil
}

// Gate returns findings at or above min that are not in the baseline.
func Gate(fs []policy.Finding, min policy.Severity, baseline map[string]bool) []policy.Finding {
	var out []policy.Finding
	for _, f := range fs {
		if f.Severity.AtLeast(min) && f.Severity != policy.SeverityNone && !baseline[f.Asset.ID] {
			out = append(out, f)
		}
	}
	return out
}
