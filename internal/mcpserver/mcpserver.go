// Package mcpserver exposes the cryptography inventory to coding agents
// over the Model Context Protocol. Every tool is read-only: it reads the
// latest snapshot the local server stored and never starts a scan, changes
// a connection or touches a secret. Free text is redacted exactly as the
// dashboard redacts it.
package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mvdmanish4/pq-inventory/internal/dashboard"
	"github.com/mvdmanish4/pq-inventory/internal/policy"
	"github.com/mvdmanish4/pq-inventory/internal/report"
)

// Backend is what the tools read. *server.Server and *server.Reader
// implement it.
type Backend interface {
	Current(ctx context.Context) (*report.Report, error)
	Changes(ctx context.Context, limit int) ([]dashboard.Change, error)
	Connections(ctx context.Context) ([]dashboard.ConnectionStatus, error)
}

// Name is the server name agents see.
const Name = "pq-inventory"

const instructions = `pq-inventory is a self-hosted inventory of the public-key cryptography (RSA, elliptic curve) in your domains, code and cloud, ranked by risk for the post-quantum migration, with a fix for each finding.

Start with get_summary. Then list_findings, usually with risk "Critical" or "High" and who_fixes_it "you", or with repo set to the repository you are working in. Call get_finding for a finding's policy, evidence and fix steps before you change code. A finding with who_fixes_it "provider" is controlled by a platform or certificate authority: say so instead of changing code.

Risk levels: Critical, High, Medium, Post-quantum ready. What to do: Replace now, Replace, Keep for now, Manual review, No action. Every verdict cites its policy rule and source, and says whether it rests on guidance or inference; keep that distinction when you explain a finding.

The tools are read-only. After a fix is merged, the next scheduled scan (or Scan now on the dashboard) updates the inventory; list_changes shows what changed.`

var readOnly = &mcp.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: new(bool)}

// New returns an MCP server whose tools read b.
func New(b Backend, version string) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: Name, Title: "pq-inventory: cryptography inventory", Version: version},
		&mcp.ServerOptions{Instructions: instructions})
	t := tools{b: b}
	mcp.AddTool(s, &mcp.Tool{Name: "get_summary", Annotations: withTitle("Summary"),
		Description: "Counts of findings by risk level, what to do, who fixes it and system, plus the policy profile, the time of the latest scan and the connected sources."},
		t.summary)
	mcp.AddTool(s, &mcp.Tool{Name: "list_findings", Annotations: withTitle("List findings"),
		Description: "List findings in rank order (most urgent first), with optional filters. Each row has the risk level, what to do, who fixes it, the policy rule, the algorithm and where it is (location, and path and line for code). Use get_finding for the fix steps."},
		t.listFindings)
	mcp.AddTool(s, &mcp.Tool{Name: "get_finding", Annotations: withTitle("Get finding"),
		Description: "One finding in full: risk, what to do, who fixes it, the policy rule and its source (guidance or inference), the advisory factors, the evidence observed and the fix recipe with steps and references."},
		t.getFinding)
	mcp.AddTool(s, &mcp.Tool{Name: "list_policies", Annotations: withTitle("List policies"),
		Description: "The rules of the policy profile the latest scan used: what each rule matches, what to do, its source and basis, and how many findings it decided."},
		t.listPolicies)
	mcp.AddTool(s, &mcp.Tool{Name: "list_changes", Annotations: withTitle("List changes"),
		Description: "Recent changes between scans, newest first: findings that are new, changed (for example a key that was replaced) or gone. Use it to confirm that a fix landed."},
		t.listChanges)
	return s
}

func withTitle(title string) *mcp.ToolAnnotations {
	a := *readOnly
	a.Title = title
	return &a
}

// HTTPHandler serves the MCP server over streamable HTTP. Each request is
// independent (no session state), which suits a localhost tool server.
func HTTPHandler(b Backend, version string) http.Handler {
	s := New(b, version)
	return mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s },
		&mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
}

// RunStdio serves the MCP server on in and out (the process's stdin and
// stdout) until ctx ends or the client disconnects.
func RunStdio(ctx context.Context, b Backend, version string, in io.Reader, out io.Writer) error {
	err := New(b, version).Run(ctx, &mcp.IOTransport{Reader: io.NopCloser(in), Writer: nopWriteCloser{out}})
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

type tools struct{ b Backend }

// errNoScan is what every tool says before the first scan.
var errNoScan = errors.New("no scan has finished yet. Run `pq-inventory serve`, connect a source on the dashboard (http://127.0.0.1:8765) and wait for the first scan")

func (t tools) current(ctx context.Context) (*report.Report, error) {
	r, err := t.b.Current(ctx)
	if err != nil {
		return nil, err
	}
	if r == nil {
		return nil, errNoScan
	}
	return r, nil
}

// ---- get_summary ----

type SummaryIn struct{}

type Count struct {
	Label string `json:"label"`
	Count int    `json:"count"`
}

type Source struct {
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	Findings   int    `json:"assets"`
	LastScan   string `json:"last_scan,omitempty"`
	LastScanOK bool   `json:"last_scan_ok"`
	LastError  string `json:"last_error,omitempty"`
}

type SummaryOut struct {
	ScannedAt     string           `json:"scanned_at"`
	Profile       string           `json:"profile"`
	Findings      int              `json:"findings"`
	ByRisk        []Count          `json:"by_risk"`
	ByWhatToDo    []Count          `json:"by_what_to_do"`
	YouFix        int              `json:"you_fix"`
	ProviderFixes int              `json:"provider_fixes"`
	BySystem      []Count          `json:"by_system"`
	Sources       []Source         `json:"sources"`
	Notes         int              `json:"scan_notes"`
	StartHere     []dashboard.Item `json:"start_here"`
}

var riskOrder = []string{"Critical", "High", "Medium", "Post-quantum ready"}
var whatOrder = []string{"Replace now", "Replace", "Keep for now", "Manual review", "No action"}

func ordered(m map[string]int, order []string) []Count {
	out := []Count{}
	seen := map[string]bool{}
	for _, k := range order {
		seen[k] = true
		if m[k] > 0 {
			out = append(out, Count{k, m[k]})
		}
	}
	var rest []string
	for k := range m {
		if !seen[k] {
			rest = append(rest, k)
		}
	}
	sort.Slice(rest, func(i, j int) bool { return m[rest[i]] > m[rest[j]] || m[rest[i]] == m[rest[j]] && rest[i] < rest[j] })
	for _, k := range rest {
		out = append(out, Count{k, m[k]})
	}
	return out
}

func (t tools) summary(ctx context.Context, _ *mcp.CallToolRequest, _ SummaryIn) (*mcp.CallToolResult, SummaryOut, error) {
	r, err := t.current(ctx)
	if err != nil {
		return nil, SummaryOut{}, err
	}
	out := SummaryOut{ScannedAt: r.GeneratedAt.UTC().Format(time.RFC3339), Profile: r.Profile.Name, Findings: len(r.Findings),
		Notes: len(r.Notes), Sources: []Source{}, StartHere: []dashboard.Item{}}
	risk, what, sys := map[string]int{}, map[string]int{}, map[string]int{}
	for _, f := range r.Findings {
		it := dashboard.ItemOf(f, false)
		risk[it.Risk]++
		what[it.WhatToDo]++
		sys[it.System]++
		if it.WhoFixesIt == "provider" {
			out.ProviderFixes++
		} else if f.Classification.Status != policy.StatusPQReady {
			out.YouFix++
		}
		if len(out.StartHere) < 5 && (it.RiskID == "critical" || it.RiskID == "high") {
			out.StartHere = append(out.StartHere, it)
		}
	}
	out.ByRisk, out.ByWhatToDo, out.BySystem = ordered(risk, riskOrder), ordered(what, whatOrder), ordered(sys, nil)
	conns, err := t.b.Connections(ctx)
	if err != nil {
		return nil, SummaryOut{}, err
	}
	for _, c := range conns {
		src := Source{Name: dashboard.Redact(c.Name), Kind: c.Kind, Findings: c.Assets, LastScanOK: c.LastRunOK,
			LastError: dashboard.Redact(c.LastError)}
		if c.LastRunAt != nil {
			src.LastScan = c.LastRunAt.UTC().Format(time.RFC3339)
		}
		out.Sources = append(out.Sources, src)
	}
	return nil, out, nil
}

// ---- list_findings ----

type ListIn struct {
	Risk       string `json:"risk,omitempty" jsonschema:"Critical, High, Medium or Post-quantum ready"`
	WhatToDo   string `json:"what_to_do,omitempty" jsonschema:"Replace now, Replace, Keep for now, Manual review or No action"`
	WhoFixesIt string `json:"who_fixes_it,omitempty" jsonschema:"you or provider"`
	System     string `json:"system,omitempty" jsonschema:"TLS, IPsec, SSH, PKI, Code signing, Wi-Fi, Identity, Libraries or Other"`
	Source     string `json:"source,omitempty" jsonschema:"where it was found: external (domains), github, gcp, import"`
	Exposure   string `json:"exposure,omitempty" jsonschema:"internet, internal or unknown"`
	Repo       string `json:"repo,omitempty" jsonschema:"only findings in this GitHub repository, as owner/name or name"`
	Rule       string `json:"rule,omitempty" jsonschema:"only findings decided by this policy rule id"`
	Query      string `json:"query,omitempty" jsonschema:"free-text search over title, algorithm, location, path, product, owner and tags"`
	Limit      int    `json:"limit,omitempty" jsonschema:"maximum rows to return (default 50, at most 500)"`
	Offset     int    `json:"offset,omitempty" jsonschema:"rows to skip, for paging"`
}

type ListOut struct {
	Total    int              `json:"total"`
	Returned int              `json:"returned"`
	Offset   int              `json:"offset"`
	Findings []dashboard.Item `json:"findings"`
}

func (t tools) listFindings(ctx context.Context, _ *mcp.CallToolRequest, in ListIn) (*mcp.CallToolResult, ListOut, error) {
	r, err := t.current(ctx)
	if err != nil {
		return nil, ListOut{}, err
	}
	fs := dashboard.Select(r, dashboard.Filter{Risk: in.Risk, WhatToDo: in.WhatToDo, WhoFixesIt: in.WhoFixesIt, System: in.System,
		Source: in.Source, Exposure: in.Exposure, Rule: in.Rule, Repo: in.Repo, Query: in.Query})
	limit := in.Limit
	if limit <= 0 {
		limit = 50
	}
	limit = min(limit, 500)
	off := max(in.Offset, 0)
	out := ListOut{Total: len(fs), Offset: off, Findings: []dashboard.Item{}}
	for i := off; i < len(fs) && len(out.Findings) < limit; i++ {
		it := dashboard.ItemOf(fs[i], false)
		it.Fix = nil // the title is the fix's title; steps are in get_finding
		out.Findings = append(out.Findings, it)
	}
	out.Returned = len(out.Findings)
	return nil, out, nil
}

// ---- get_finding ----

type GetIn struct {
	ID string `json:"id" jsonschema:"the finding id from list_findings"`
}

func (t tools) getFinding(ctx context.Context, _ *mcp.CallToolRequest, in GetIn) (*mcp.CallToolResult, dashboard.Item, error) {
	r, err := t.current(ctx)
	if err != nil {
		return nil, dashboard.Item{}, err
	}
	for _, f := range r.Findings {
		if f.Asset.ID == in.ID {
			return nil, dashboard.ItemOf(f, true), nil
		}
	}
	return nil, dashboard.Item{}, fmt.Errorf("no finding with id %q in the latest scan; list_findings gives the current ids", in.ID)
}

// ---- list_policies ----

type PoliciesIn struct{}

func (t tools) listPolicies(ctx context.Context, _ *mcp.CallToolRequest, _ PoliciesIn) (*mcp.CallToolResult, dashboard.Policies, error) {
	r, err := t.b.Current(ctx) // the profile is useful before the first scan too
	if err != nil {
		return nil, dashboard.Policies{}, err
	}
	p, err := dashboard.PoliciesOf(r)
	return nil, p, err
}

// ---- list_changes ----

type ChangesIn struct {
	Limit int `json:"limit,omitempty" jsonschema:"maximum changes to return (default 50, at most 500)"`
}

type ChangeOut struct {
	At      string          `json:"at"`
	Kind    string          `json:"kind"` // new, changed, gone
	Finding dashboard.Item  `json:"finding"`
	Before  *dashboard.Item `json:"before,omitempty"`
}

type ChangesOut struct {
	Changes []ChangeOut `json:"changes"`
}

func (t tools) listChanges(ctx context.Context, _ *mcp.CallToolRequest, in ChangesIn) (*mcp.CallToolResult, ChangesOut, error) {
	limit := in.Limit
	if limit <= 0 {
		limit = 50
	}
	cs, err := t.b.Changes(ctx, min(limit, 500))
	if err != nil {
		return nil, ChangesOut{}, err
	}
	out := ChangesOut{Changes: []ChangeOut{}}
	for _, c := range cs {
		co := ChangeOut{At: c.At.UTC().Format(time.RFC3339), Kind: c.Kind, Finding: brief(dashboard.ItemOf(c.Finding, false))}
		if c.Before != nil {
			b := brief(dashboard.ItemOf(*c.Before, false))
			co.Before = &b
		}
		out.Changes = append(out.Changes, co)
	}
	return nil, out, nil
}

func brief(it dashboard.Item) dashboard.Item {
	it.Fix, it.Policy = nil, nil
	return it
}
