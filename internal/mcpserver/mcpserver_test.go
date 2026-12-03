package mcpserver

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
	"github.com/mvdmanish4/pq-inventory/internal/dashboard"
	"github.com/mvdmanish4/pq-inventory/internal/fix"
	"github.com/mvdmanish4/pq-inventory/internal/policy"
	"github.com/mvdmanish4/pq-inventory/internal/report"
)

const fakeToken = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"

type fake struct {
	rep     *report.Report
	changes []dashboard.Change
}

func (f *fake) Current(context.Context) (*report.Report, error) { return f.rep, nil }
func (f *fake) Changes(_ context.Context, limit int) ([]dashboard.Change, error) {
	return f.changes[:min(limit, len(f.changes))], nil
}
func (f *fake) Connections(context.Context) ([]dashboard.ConnectionStatus, error) {
	at := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	return []dashboard.ConnectionStatus{{LastRunAt: &at, LastRunOK: true, Assets: 3}}, nil
}

func fixture(t *testing.T) *fake {
	t.Helper()
	now := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	assets := []asset.CryptoAsset{
		{Source: asset.SourceGitHub, Location: "github:example-org/app/src/sign.go:12", Path: "src/sign.go", Line: 12,
			Usage: asset.UsageSignature, Algorithm: "RSA-1024", KeyBits: 1024, Exposure: asset.ExposureInternal,
			Evidence:   asset.Evidence{Observed: "rsa.GenerateKey(rand.Reader, 1024) // " + fakeToken, ObservedAt: now},
			Attributes: map[string]string{"client_secret": "hunter2-do-not-show"}},
		{Source: asset.SourceExternal, Location: "tls://shop.example.com:443", Usage: asset.UsageKeyExchange, Algorithm: "X25519",
			Exposure: asset.ExposureInternet, Evidence: asset.Evidence{Observed: "negotiated X25519", ObservedAt: now},
			Attributes: map[string]string{"role": "negotiated"}},
		{Source: asset.SourceExternal, Location: "tls://shop.example.com:443", Usage: asset.UsageKeyExchange, Algorithm: "X25519MLKEM768",
			Exposure: asset.ExposureInternet, Evidence: asset.Evidence{Observed: "negotiated X25519MLKEM768", ObservedAt: now}},
	}
	for i := range assets {
		assets[i].Finalize()
	}
	prof, err := policy.Load(policy.DefaultProfile)
	if err != nil {
		t.Fatal(err)
	}
	book, err := fix.Load()
	if err != nil {
		t.Fatal(err)
	}
	fs := policy.Evaluate(prof, assets, book.For)
	rep := report.Build("test", prof, map[string]string{"github": "1"}, fs, nil, time.Second)
	before := fs[0]
	before.Asset.Algorithm = "RSA-512"
	return &fake{rep: rep, changes: []dashboard.Change{{At: now, Kind: "changed", Finding: fs[0], Before: &before}}}
}

func connect(t *testing.T, b Backend) *mcp.ClientSession {
	t.Helper()
	ctx := context.Background()
	ct, st := mcp.NewInMemoryTransports()
	if _, err := New(b, "test").Connect(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs
}

// call runs a tool and decodes its structured result into out. It returns
// the raw JSON so tests can check what is never sent.
func call(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any, out any) string {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if res.IsError {
		t.Fatalf("%s: tool error: %v", name, res.Content)
	}
	raw, _ := json.Marshal(res.StructuredContent)
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	return string(raw)
}

func TestToolsAreReadOnly(t *testing.T) {
	cs := connect(t, fixture(t))
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"get_summary": true, "list_findings": true, "get_finding": true, "list_policies": true, "list_changes": true}
	if len(res.Tools) != len(want) {
		t.Fatalf("got %d tools, want %d", len(res.Tools), len(want))
	}
	for _, tl := range res.Tools {
		if !want[tl.Name] {
			t.Errorf("unexpected tool %q", tl.Name)
		}
		if tl.Annotations == nil || !tl.Annotations.ReadOnlyHint {
			t.Errorf("%s is not marked read-only", tl.Name)
		}
	}
}

func TestSummary(t *testing.T) {
	cs := connect(t, fixture(t))
	var s SummaryOut
	call(t, cs, "get_summary", nil, &s)
	if s.Findings != 3 || s.Profile != policy.DefaultProfile || len(s.Sources) != 1 {
		t.Fatalf("summary: %+v", s)
	}
	total := 0
	for _, c := range s.ByRisk {
		total += c.Count
		if c.Label != "Critical" && c.Label != "High" && c.Label != "Medium" && c.Label != "Post-quantum ready" {
			t.Errorf("risk label %q", c.Label)
		}
	}
	if total != 3 {
		t.Errorf("risk counts add to %d", total)
	}
	if len(s.StartHere) == 0 {
		t.Error("no start-here findings")
	}
}

func TestListAndGetFinding(t *testing.T) {
	cs := connect(t, fixture(t))
	var all ListOut
	call(t, cs, "list_findings", nil, &all)
	if all.Total != 3 || all.Findings[0].Rank != 1 {
		t.Fatalf("list: %+v", all)
	}
	var repo ListOut
	call(t, cs, "list_findings", map[string]any{"repo": "example-org/app"}, &repo)
	if repo.Total != 1 || repo.Findings[0].Path != "src/sign.go" || repo.Findings[0].Line != 12 {
		t.Fatalf("repo filter: %+v", repo)
	}
	it := repo.Findings[0]
	if it.WhatToDo != "Replace now" || it.WhoFixesIt != "you" {
		t.Errorf("what to do %q, who %q", it.WhatToDo, it.WhoFixesIt)
	}
	if it.Fix != nil && len(it.Fix.Steps) > 0 {
		t.Error("list rows carry fix steps")
	}
	var ready ListOut
	call(t, cs, "list_findings", map[string]any{"risk": "Post-quantum ready"}, &ready)
	if ready.Total != 1 || ready.Findings[0].WhatToDo != "No action" {
		t.Fatalf("ready filter: %+v", ready)
	}
	var page ListOut
	call(t, cs, "list_findings", map[string]any{"limit": 1, "offset": 1}, &page)
	if page.Total != 3 || page.Returned != 1 || page.Findings[0].Rank != 2 {
		t.Fatalf("paging: %+v", page)
	}

	var full dashboard.Item
	raw := call(t, cs, "get_finding", map[string]any{"id": it.ID}, &full)
	if full.Fix == nil || len(full.Fix.Steps) == 0 {
		t.Error("no fix steps")
	}
	if full.Policy == nil || full.Policy.Source == "" || full.Policy.Basis == "" {
		t.Errorf("policy: %+v", full.Policy)
	}
	if full.Evidence == "" {
		t.Error("no evidence")
	}
	for _, secret := range []string{fakeToken, "hunter2"} {
		if strings.Contains(raw, secret) {
			t.Errorf("get_finding sent %q", secret)
		}
	}

	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "get_finding", Arguments: map[string]any{"id": "nope"}})
	if err != nil || !res.IsError {
		t.Errorf("unknown id: err %v, result %+v", err, res)
	}
}

func TestPoliciesAndChanges(t *testing.T) {
	cs := connect(t, fixture(t))
	var p dashboard.Policies
	call(t, cs, "list_policies", nil, &p)
	if p.Profile != policy.DefaultProfile || len(p.Rules) == 0 {
		t.Fatalf("policies: %+v", p)
	}
	n := 0
	for _, r := range p.Rules {
		n += r.Findings
		if r.Source == "" || r.Basis == "" {
			t.Errorf("rule %s has no source or basis", r.ID)
		}
	}
	if n+p.Unmatched != 3 {
		t.Errorf("rules decided %d findings, %d unmatched", n, p.Unmatched)
	}
	var c ChangesOut
	raw := call(t, cs, "list_changes", nil, &c)
	if len(c.Changes) != 1 || c.Changes[0].Kind != "changed" || c.Changes[0].Before == nil {
		t.Fatalf("changes: %+v", c)
	}
	if strings.Contains(raw, fakeToken) {
		t.Error("list_changes sent a token")
	}
}

func TestNoScanYet(t *testing.T) {
	cs := connect(t, &fake{})
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "get_summary"})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Content[0].(*mcp.TextContent).Text, "pq-inventory serve") {
		t.Errorf("before the first scan: %+v", res.Content)
	}
	// The profile's rules are useful before any scan.
	var p dashboard.Policies
	call(t, cs, "list_policies", nil, &p)
	if len(p.Rules) == 0 {
		t.Error("no rules before the first scan")
	}
}

func TestHTTP(t *testing.T) {
	ts := httptest.NewServer(HTTPHandler(fixture(t), "test"))
	defer ts.Close()
	ctx := context.Background()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test"}, nil).Connect(ctx, &mcp.StreamableClientTransport{Endpoint: ts.URL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	var s SummaryOut
	call(t, cs, "get_summary", nil, &s)
	if s.Findings != 3 {
		t.Fatalf("summary over HTTP: %+v", s)
	}
}
