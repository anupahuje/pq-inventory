package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/mvdmanish4/pq-inventory/internal/fix"
	"github.com/mvdmanish4/pq-inventory/internal/policy"
)

// WriteJSON writes the full record.
func WriteJSON(w io.Writer, r *Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

func cell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	return strings.ReplaceAll(s, "\n", " ")
}

func code(s string) string { return "`" + strings.ReplaceAll(s, "`", "'") + "`" }

func badge(b policy.Basis) string {
	switch b {
	case policy.BasisGuidance:
		return "guidance"
	case policy.BasisInference:
		return "INFERENCE"
	}
	return "no rule"
}

// WriteMarkdown writes the report for people.
func WriteMarkdown(w io.Writer, r *Report) error {
	var b strings.Builder
	p := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }

	p("# Post-quantum cryptography inventory\n\n")
	p("Generated %s by pq-inventory %s in %s. Profile: **%s** (`%s` v%d).\n\n",
		r.GeneratedAt.Format("2006-01-02 15:04 MST"), r.Version, r.Duration, r.Profile.Title, r.Profile.Name, r.Profile.Version)
	if len(r.Inputs) > 0 {
		p("Inputs: ")
		var in []string
		for _, k := range sortedKeys(r.Inputs) {
			in = append(in, fmt.Sprintf("%s %s", k, code(r.Inputs[k])))
		}
		p("%s.\n\n", strings.Join(in, ", "))
	}
	p("> %s\n\n", r.Applicability)

	p("## Verdict\n\n%s\n\n", r.Verdict())
	p("| Risk | Count | Meaning |\n|---|---|---|\n")
	meaning := map[string]string{
		"Critical":           "Must be replaced, and internet-facing or flagged mission-critical, long-lived data or widely depended on.",
		"High":               "Must be replaced, but not exposed to the internet.",
		"Medium":             "Fine for now (a stopgap such as RSA-3072 or P-384), or no rule matched and it needs manual review.",
		"Post-quantum ready": "Already post-quantum safe. Nothing to do.",
	}
	for _, c := range r.RiskCounts() {
		p("| %s | %d | %s |\n", c.Label, c.Count, meaning[c.Label])
	}
	p("\nEach finding says what its status rests on: **guidance** (a published source says so) or **INFERENCE** (an expert's reading, not a published statement or a confirmed break). Where the usual explanation rests on a different basis than the status, both are shown.\n\n")

	if top := r.TopFixes(5); len(top) > 0 {
		p("## Start here\n\n")
		for i, f := range top {
			p("%d. **%s** (%s, %s)\n", i+1, f.Fix.Title, policy.RiskLabel(f.Tier), code(f.Asset.Location))
		}
		p("\n")
	}

	p("## Findings by action\n\n")
	for _, g := range r.ByAction() {
		if g.ID == fix.ActionNone {
			continue
		}
		p("### %s (%d)\n\n", g.Title, len(g.Findings))
		for _, f := range g.Findings {
			writeFinding(&b, f)
		}
	}

	writeTLSSection(&b, r)
	writeMitigation(&b, r)

	p("## Full inventory\n\n")
	p("| # | Risk | Source | Location | Usage | Algorithm | What to do | Basis | Product | Owner | Fingerprint |\n|---|---|---|---|---|---|---|---|---|---|---|\n")
	for _, f := range r.Findings {
		a := f.Asset
		fp := a.Fingerprint
		if len(fp) > 23 {
			fp = fp[:23] + "…"
		}
		p("| %d | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n", f.Rank, policy.RiskLabel(f.Tier), a.Source, cell(code(a.Location)), a.Usage,
			a.Algorithm, f.Classification.Status.Label(), badge(f.Classification.Basis), cell(a.Product), cell(a.Owner), fp)
	}
	p("\n")

	if len(r.Notes) > 0 {
		p("## Probes that returned nothing\n\n")
		p("These are expected for hosts that do not run the service (for example no SSH on port 22, or no OIDC discovery).\n\n")
		p("| Target | Probe | Detail |\n|---|---|---|\n")
		for _, n := range r.Notes {
			p("| %s | %s | %s |\n", cell(n.Target), n.Probe, cell(n.Detail))
		}
		p("\n")
	}

	p("## About this report\n\n")
	p("- pq-inventory is read-only: TLS handshakes, an SSH key exchange that stops before authentication, and HTTP GETs of public discovery documents. It sends no telemetry.\n")
	p("- Keys are reported by algorithm, size and public fingerprint only. Private key material is never recorded.\n")
	p("- Profile: %s\n", cell(r.Profile.Description))
	_, err := io.WriteString(w, b.String())
	return err
}

func writeFinding(b *strings.Builder, f policy.Finding) {
	a := f.Asset
	c := f.Classification
	title := a.Algorithm
	if f.Fix != nil {
		title = f.Fix.Title
	}
	fmt.Fprintf(b, "#### %d. %s\n\n", f.Rank, title)
	fmt.Fprintf(b, "- **Where:** %s (%s, %s exposure)\n", code(a.Location), a.Usage, a.Exposure)
	fmt.Fprintf(b, "- **Algorithm:** %s", a.Algorithm)
	if a.KeyBits > 0 && !strings.Contains(a.Algorithm, fmt.Sprint(a.KeyBits)) {
		fmt.Fprintf(b, " (%d bits)", a.KeyBits)
	}
	if a.Fingerprint != "" {
		fmt.Fprintf(b, ", public key %s", code(a.Fingerprint))
	}
	b.WriteString("\n")
	fmt.Fprintf(b, "- **Risk:** %s\n", policy.RiskLabel(f.Tier))
	fmt.Fprintf(b, "- **What to do:** %s. Based on **%s**: %s\n", c.Status.Label(), badge(c.Basis), c.Source)
	if c.Rationale != "" {
		fmt.Fprintf(b, "- **Why, based on %s:** %s Source: %s\n", badge(c.RationaleBasis), c.Rationale, c.RationaleSource)
	}
	if c.Note != "" {
		fmt.Fprintf(b, "- **Note:** %s\n", strings.TrimSpace(c.Note))
	}
	fmt.Fprintf(b, "- **Observed:** %s\n", a.Evidence.Observed)
	if a.Product != "" {
		fmt.Fprintf(b, "- **Product:** %s\n", a.Product)
	}
	if a.Owner != "" || len(a.Tags) > 0 {
		fmt.Fprintf(b, "- **Owner:** %s %s\n", a.Owner, strings.Join(a.Tags, ", "))
	}
	if f.Fix != nil {
		b.WriteString("- **Fix:**\n")
		for i, s := range f.Fix.Steps {
			fmt.Fprintf(b, "  %d. %s\n", i+1, s)
		}
		if len(f.Fix.References) > 0 {
			fmt.Fprintf(b, "  References: %s\n", strings.Join(f.Fix.References, " · "))
		}
	}
	b.WriteString("\n")
}

func writeMitigation(b *strings.Builder, r *Report) {
	var rows []policy.Finding
	for _, f := range r.Findings {
		if f.Fix != nil && f.Fix.Action == fix.ActionCannotFixYet {
			rows = append(rows, f)
		}
	}
	b.WriteString("## Mitigation plan\n\n")
	var tlsRows []TLSEndpoint
	for _, e := range r.TLS {
		if e.Verdict == VerdictMitigationPlan || e.Verdict == VerdictTLS12CNSA {
			tlsRows = append(tlsRows, e)
		}
	}
	if len(tlsRows) > 0 {
		b.WriteString("TLS services that cannot meet the TLS target as observed, or stay on TLS 1.2 with CNSA 1.0 suites.\n\n")
		b.WriteString("| Endpoint | Kind | Product | Highest version | Status | Reason and next step |\n|---|---|---|---|---|---|\n")
		for _, e := range tlsRows {
			hv := "below TLS 1.2"
			switch {
			case e.TLS13:
				hv = "TLS 1.3"
			case e.TLS12:
				hv = "TLS 1.2"
			}
			fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %s |\n", cell(code(e.Endpoint)), e.Kind, cell(e.Product), hv, e.Verdict, cell(e.VerdictText))
		}
		b.WriteString("\n")
	}
	if len(rows) == 0 {
		b.WriteString("Nothing found that you cannot fix yourself. Add items here yourself if a fix above is blocked.\n\n")
		return
	}
	b.WriteString("Items you cannot fix yet: record the product, owner, compensating controls and the vendor's date.\n\n")
	b.WriteString("| Product or provider | Location | Algorithm | Criticality | Owner | Proposed path |\n|---|---|---|---|---|---|\n")
	for _, f := range rows {
		a := f.Asset
		prod := a.Product
		if prod == "" {
			prod = a.Attributes["issuer"]
		}
		crit := strings.Join(a.Tags, ", ")
		if crit == "" {
			crit = string(f.Severity)
		}
		fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %s |\n", cell(prod), cell(code(a.Location)), a.Algorithm, crit, cell(a.Owner), cell(f.Fix.Title))
	}
	b.WriteString("\n")
}

func writeTLSSection(b *strings.Builder, r *Report) {
	if len(r.TLS) == 0 {
		return
	}
	n := map[string]int{}
	for _, e := range r.TLS {
		n[e.Verdict]++
	}
	b.WriteString("## TLS 1.3 readiness\n\n")
	fmt.Fprintf(b, "Each TLS server and load balancer against the TLS target: TLS 1.3, hybrid post-quantum key exchange per RFC 10024 where available, weaker curves and deprecated DH groups removed, and TLS 1.2 per CNSA 1.0 (RFC 9151) only where TLS 1.3 is not possible. %d ready, %d need changes, %d on TLS 1.2 per CNSA 1.0, %d for the mitigation plan.\n\n",
		n[VerdictReady], n[VerdictUpgrade], n[VerdictTLS12CNSA], n[VerdictMitigationPlan])
	b.WriteString("| Endpoint | Kind | Exposure | TLS 1.3 | TLS 1.2 | Legacy | Post-quantum | Weaker groups | TLS 1.2 CNSA 1.0 | Verdict |\n|---|---|---|---|---|---|---|---|---|---|\n")
	yn := func(v bool) string {
		if v {
			return "yes"
		}
		return "no"
	}
	for _, e := range r.TLS {
		cnsa := "n/a"
		if e.CNSA1TLS12 != nil {
			cnsa = yn(*e.CNSA1TLS12)
		}
		fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n", cell(code(e.Endpoint)), e.Kind, e.Exposure, yn(e.TLS13), yn(e.TLS12), yn(e.Legacy), e.PQ, cell(strings.Join(e.WeakGroups, ", ")), cnsa, e.Verdict)
	}
	b.WriteString("\n")
	for _, e := range r.TLS {
		if len(e.Steps) == 0 {
			continue
		}
		fmt.Fprintf(b, "### %s\n\n%s\n\n", code(e.Endpoint), e.VerdictText)
		if e.Policy != "" {
			fmt.Fprintf(b, "Configured: %s\n\n", e.Policy)
		}
		for i, s := range e.Steps {
			fmt.Fprintf(b, "%d. %s\n", i+1, s)
		}
		fmt.Fprintf(b, "\nValidate: %s\n\n", e.Validate)
	}
}
