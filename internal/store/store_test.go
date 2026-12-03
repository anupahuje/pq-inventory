package store

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
	"github.com/mvdmanish4/pq-inventory/internal/connector"
)

var ctx = context.Background()

func open(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), FileName)
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, path
}

func mk(loc, alg string) asset.CryptoAsset {
	a := asset.CryptoAsset{Source: asset.SourceImport, Location: loc, Usage: asset.UsageCertificate, Algorithm: alg,
		Attributes: map[string]string{"k": "v"}, Tags: []string{"critical"}}
	a.Finalize()
	return a
}

func TestFileModeAndIdempotentMigrations(t *testing.T) {
	s, path := open(t)
	if _, err := s.SaveConnection(ctx, connector.Connection{Kind: "import", Name: "n"}); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		matches, _ := filepath.Glob(path + "*")
		for _, m := range matches { // the db and its -wal / -shm files
			st, _ := os.Stat(m)
			if st.Mode().Perm() != 0o600 {
				t.Errorf("%s mode = %o, want 600", filepath.Base(m), st.Mode().Perm())
			}
		}
	}
	v1, _ := s.SchemaVersion(ctx)
	if v1 < 1 {
		t.Fatalf("schema version = %d", v1)
	}
	// Migrating again changes nothing, in the same handle and after reopen.
	if err := s.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s2, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s2.Close()
	v2, _ := s2.SchemaVersion(ctx)
	var n int
	s2.db.QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&n)
	if v2 != v1 || n != v1 {
		t.Errorf("after reopen: version %d (was %d), %d migration rows", v2, v1, n)
	}
	cs, _ := s2.ListConnections(ctx)
	if len(cs) != 1 {
		t.Errorf("data lost across reopen: %d connections", len(cs))
	}
	// A database from a newer build is refused, not silently used.
	s2.db.Exec(`INSERT INTO schema_migrations(version, name, applied_at) VALUES (9999, 'future', 0)`)
	if err := s2.migrate(ctx); err == nil {
		t.Error("want an error for a newer schema")
	}
}

func TestConnectionsRoundTrip(t *testing.T) {
	s, _ := open(t)
	c, err := s.SaveConnection(ctx, connector.Connection{Kind: "github", Name: "example-org", Config: map[string]string{"org": "example-org"}})
	if err != nil || c.ID == "" {
		t.Fatalf("%+v %v", c, err)
	}
	c.Name, c.Config["interval"] = "renamed", "12h"
	if _, err := s.SaveConnection(ctx, c); err != nil {
		t.Fatal(err)
	}
	s.SaveConnection(ctx, connector.Connection{Kind: "domains", Name: "Domains"})
	list, _ := s.ListConnections(ctx)
	if len(list) != 2 || list[0].ID != c.ID || list[0].Name != "renamed" || list[0].Config["interval"] != "12h" || list[1].Config == nil {
		t.Errorf("list = %+v", list)
	}
	got, err := s.GetConnection(ctx, c.ID)
	if err != nil || got.Config["org"] != "example-org" {
		t.Errorf("get = %+v %v", got, err)
	}
	if _, err := s.GetConnection(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("err = %v", err)
	}
	if _, err := s.SaveConnection(ctx, connector.Connection{Name: "no kind"}); err == nil {
		t.Error("want an error without a kind")
	}
}

func TestRunsAndLatestAssets(t *testing.T) {
	s, _ := open(t)
	c, _ := s.SaveConnection(ctx, connector.Connection{Kind: "gcp", Name: "example-project"})
	if _, ok, _ := s.LatestAssets(ctx, c.ID); ok {
		t.Fatal("latest before any run")
	}
	if _, ok, _ := s.LastRun(ctx, c.ID); ok {
		t.Fatal("last run before any run")
	}

	r1, _ := s.BeginRun(ctx, c.ID)
	if lr, ok, _ := s.LastRun(ctx, c.ID); !ok || lr.FinishedAt != nil {
		t.Errorf("unfinished run = %+v", lr)
	}
	res := connector.Result{
		Assets:  []asset.CryptoAsset{mk("a.example.com:443", "RSA-2048"), mk("b.example.com:443", "ECDSA-P256")},
		Notes:   []asset.Note{{Target: "x", Probe: "kms", Detail: "skipped"}},
		Targets: []connector.Target{{Host: "lb.example.com", Probe: "tls", Source: "load balancer", Exposure: asset.ExposureInternet}},
	}
	if err := s.FinishRun(ctx, r1, res, nil); err != nil {
		t.Fatal(err)
	}
	l, ok, err := s.LatestAssets(ctx, c.ID)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if len(l.Assets) != 2 || l.Assets[0].Location != "a.example.com:443" || l.Assets[0].Attributes["k"] != "v" || l.Assets[1].ID != res.Assets[1].ID ||
		len(l.Notes) != 1 || len(l.Targets) != 1 || l.Targets[0].Host != "lb.example.com" || !l.Run.OK || l.Run.Assets != 2 || l.Run.FinishedAt == nil {
		t.Errorf("latest = %+v", l)
	}

	// A failed run keeps the previous result current and records the error.
	r2, _ := s.BeginRun(ctx, c.ID)
	if err := s.FinishRun(ctx, r2, connector.Result{Notes: []asset.Note{{Detail: "why"}}}, errors.New("permission denied")); err != nil {
		t.Fatal(err)
	}
	l, ok, _ = s.LatestAssets(ctx, c.ID)
	if !ok || l.Run.ID != r1 || len(l.Assets) != 2 {
		t.Errorf("after failure: latest = run %d, %d assets", l.Run.ID, len(l.Assets))
	}
	lr, _, _ := s.LastRun(ctx, c.ID)
	if lr.OK || lr.Error != "permission denied" || lr.Notes != 1 {
		t.Errorf("failed run = %+v", lr)
	}
	if ns, _ := s.RunNotes(ctx, c.ID); len(ns) != 1 || ns[0].Detail != "why" {
		t.Errorf("failed run notes = %v", ns)
	}

	// The next success replaces the stored assets.
	r3, _ := s.BeginRun(ctx, c.ID)
	s.FinishRun(ctx, r3, connector.Result{Assets: []asset.CryptoAsset{mk("c.example.com:443", "ML-DSA-65")}}, nil)
	l, _, _ = s.LatestAssets(ctx, c.ID)
	if l.Run.ID != r3 || len(l.Assets) != 1 || len(l.Notes) != 0 || len(l.Targets) != 0 {
		t.Errorf("after second success = %+v", l)
	}
	var rows int
	s.db.QueryRow(`SELECT COUNT(*) FROM run_assets`).Scan(&rows)
	if rows != 1 {
		t.Errorf("old run assets not pruned: %d rows", rows)
	}
	if runs, _ := s.Runs(ctx, c.ID, 10); len(runs) != 3 || runs[0].ID != r3 || runs[2].Assets != 2 {
		t.Errorf("run log = %+v", runs)
	}

	// Interrupted runs are closed at startup.
	r4, _ := s.BeginRun(ctx, c.ID)
	s.AbandonRuns(ctx)
	lr, _, _ = s.LastRun(ctx, c.ID)
	if lr.ID != r4 || lr.FinishedAt == nil || lr.OK || lr.Error == "" {
		t.Errorf("abandoned run = %+v", lr)
	}
}

func TestDeleteConnectionPurgesItsDataOnly(t *testing.T) {
	s, _ := open(t)
	a, _ := s.SaveConnection(ctx, connector.Connection{Kind: "gcp", Name: "a"})
	b, _ := s.SaveConnection(ctx, connector.Connection{Kind: "gcp", Name: "b"})
	for _, c := range []connector.Connection{a, b} {
		r, _ := s.BeginRun(ctx, c.ID)
		s.FinishRun(ctx, r, connector.Result{Assets: []asset.CryptoAsset{mk(c.Name+".example.com", "RSA-2048")}, Notes: []asset.Note{{Detail: c.Name}}}, nil)
	}
	running, _ := s.BeginRun(ctx, a.ID)
	if err := s.DeleteConnection(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	for table, want := range map[string]int{"connections": 1, "runs": 1, "run_assets": 1, "run_notes": 1} {
		var n int
		s.db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n)
		if n != want {
			t.Errorf("%s has %d rows, want %d", table, n, want)
		}
	}
	if _, ok, _ := s.LatestAssets(ctx, a.ID); ok {
		t.Error("deleted connection still has assets")
	}
	if l, ok, _ := s.LatestAssets(ctx, b.ID); !ok || len(l.Assets) != 1 {
		t.Error("other connection lost its assets")
	}
	// A run that finishes after its connection was deleted stores nothing.
	err := s.FinishRun(ctx, running, connector.Result{Assets: []asset.CryptoAsset{mk("late.example.com", "RSA-2048")}}, nil)
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("late finish err = %v", err)
	}
	var n int
	s.db.QueryRow(`SELECT COUNT(*) FROM run_assets`).Scan(&n)
	if n != 1 {
		t.Errorf("late finish wrote assets: %d rows", n)
	}
	if err := s.DeleteConnection(ctx, "unknown"); err != nil {
		t.Errorf("deleting an unknown id: %v", err)
	}
}

func TestSnapshots(t *testing.T) {
	s, _ := open(t)
	if _, ok, _ := s.LatestSnapshot(ctx); ok {
		t.Fatal("snapshot before any save")
	}
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 3; i++ {
		rep, _ := json.Marshal(map[string]int{"n": i})
		if _, err := s.SaveSnapshot(ctx, Snapshot{At: base.Add(time.Duration(i) * time.Hour), Summary: json.RawMessage(`{"flagged":1}`), Report: rep}); err != nil {
			t.Fatal(err)
		}
	}
	list, _ := s.Snapshots(ctx, 2)
	if len(list) != 2 || !list[0].At.Equal(base.Add(2*time.Hour)) || string(list[0].Summary) != `{"flagged":1}` || string(list[0].Changes) != "[]" || list[0].Report != nil {
		t.Errorf("list = %+v", list)
	}
	if all, _ := s.Snapshots(ctx, 0); len(all) != 3 {
		t.Errorf("all = %d", len(all))
	}
	latest, ok, _ := s.LatestSnapshot(ctx)
	if !ok || string(latest.Report) != `{"n":2}` {
		t.Errorf("latest = %+v", latest)
	}
	if _, err := s.SaveSnapshot(ctx, Snapshot{Report: json.RawMessage(`{not json`)}); err == nil {
		t.Error("want an error for invalid JSON")
	}
}
