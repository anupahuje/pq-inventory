package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanEndToEnd(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "https://")

	dir := t.TempDir()
	t.Chdir(dir)
	var out, errb bytes.Buffer
	code := run([]string{"scan", "--domains", host, "--out", "r", "--timeout", "3s", "--fail-on", "critical"}, &out, &errb)
	if code != exitOK && code != exitGate {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	md, err := os.ReadFile(filepath.Join(dir, "r", "report.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"## Verdict", "X25519MLKEM768", "## Mitigation plan", "## Full inventory", "PP-26-4956"} {
		if !bytes.Contains(md, []byte(want)) {
			t.Errorf("report.md missing %q", want)
		}
	}
	var inv struct {
		Findings []struct {
			Fix *struct{ Title string } `json:"fix"`
		} `json:"findings"`
	}
	data, _ := os.ReadFile(filepath.Join(dir, "r", "inventory.json"))
	if err := json.Unmarshal(data, &inv); err != nil {
		t.Fatal(err)
	}
	if len(inv.Findings) == 0 {
		t.Fatal("no findings")
	}
	for _, f := range inv.Findings {
		if f.Fix == nil || f.Fix.Title == "" {
			t.Fatal("every finding must have a fix")
		}
	}
	if !strings.Contains(out.String(), "Start here:") || !strings.Contains(out.String(), "Critical 0 · High 3 · Medium 2 · Post-quantum ready 2") {
		t.Errorf("terminal summary missing: %s", out.String())
	}

	// The same scan as baseline: nothing new, so the gate passes.
	out.Reset()
	errb.Reset()
	code = run([]string{"scan", "--domains", host, "--out", "r2", "--timeout", "3s", "--fail-on", "low", "--baseline", "r/inventory.json", "--quiet"}, &out, &errb)
	if code != exitOK {
		t.Fatalf("gate with baseline should pass, exit %d: %s", code, errb.String())
	}
	// Without a baseline, low findings fail the gate.
	code = run([]string{"scan", "--domains", host, "--out", "r3", "--timeout", "3s", "--fail-on", "low", "--quiet"}, &out, &errb)
	if code != exitGate {
		t.Fatalf("want gate failure, got %d", code)
	}
}

func TestInitWritesConfigThatScanReads(t *testing.T) {
	t.Chdir(t.TempDir())
	var out, errb bytes.Buffer
	if code := run([]string{"init", "example.test"}, &out, &errb); code != exitOK {
		t.Fatalf("init: %d %s", code, errb.String())
	}
	o, err := parseScan(nil, &errb)
	if err != nil {
		t.Fatal(err)
	}
	if len(o.cfg.Domains) != 1 || o.cfg.Domains[0] != "example.test" {
		t.Fatalf("scan did not read config: %+v", o.cfg)
	}
}

func TestNothingToScan(t *testing.T) {
	t.Chdir(t.TempDir())
	var out, errb bytes.Buffer
	if code := run([]string{"scan"}, &out, &errb); code != exitUsage {
		t.Fatalf("want usage error, got %d", code)
	}
}
