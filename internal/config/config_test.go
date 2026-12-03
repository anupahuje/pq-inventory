package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

func TestTemplateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, DefaultFile)
	if err := os.WriteFile(f, []byte(Render([]string{"example.test"})), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := Load(f, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Domains) != 1 || c.Profile != "interim-2026-12" || c.Output != "pq-report" {
		t.Fatalf("unexpected config %+v", c)
	}
}

func TestMissingDefaultIsFine(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), DefaultFile), false); err != nil {
		t.Fatal(err)
	}
}

func TestApply(t *testing.T) {
	c := &Config{Owners: []OwnerRule{
		{Match: "api.", Owner: "platform", Tags: []string{asset.TagCritical}},
		{Match: "*:443", Tags: []string{asset.TagWidelyDependedOn}},
	}}
	as := []asset.CryptoAsset{{Location: "api.example.test:443"}, {Location: "ssh://other:22"}}
	c.Apply(as)
	if as[0].Owner != "platform" || len(as[0].Tags) != 2 {
		t.Fatalf("bad apply: %+v", as[0])
	}
	if as[1].Owner != "" || len(as[1].Tags) != 0 {
		t.Fatalf("should not match: %+v", as[1])
	}
}
