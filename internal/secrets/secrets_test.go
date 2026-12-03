package secrets

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/zalando/go-keyring"

	"github.com/mvdmanish4/pq-inventory/internal/connector"
)

var _ connector.Secrets = (*Store)(nil)

const secretValue = "ghs_exampleTokenValue0123456789abcdef"

func perm(t *testing.T, path string) os.FileMode {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return st.Mode().Perm()
}

func TestFileFallbackRoundTripAndPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	s, err := Open(dir, FileOnly)
	if err != nil {
		t.Fatal(err)
	}
	if s.Backend() != "file" {
		t.Fatalf("backend = %s", s.Backend())
	}
	if _, err := s.Get("c1", "token"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get before Set: %v", err)
	}
	if err := s.Set("c1", "token", secretValue); err != nil {
		t.Fatal(err)
	}
	if err := s.Set("c1", "private_key", "line1\nline2"); err != nil {
		t.Fatal(err)
	}
	if err := s.Set("c2", "token", "other-connection-value"); err != nil {
		t.Fatal(err)
	}
	if v, err := s.Get("c1", "token"); err != nil || v != secretValue {
		t.Fatalf("Get = %q, %v", v, err)
	}
	if runtime.GOOS != "windows" {
		if p := perm(t, dir); p != 0o700 {
			t.Errorf("data dir mode = %o, want 700", p)
		}
		for _, f := range []string{ValueFile, IndexFile} {
			if p := perm(t, filepath.Join(dir, f)); p != 0o600 {
				t.Errorf("%s mode = %o, want 600", f, p)
			}
		}
	}
	// The index lists names, never values.
	idx, _ := os.ReadFile(filepath.Join(dir, IndexFile))
	if strings.Contains(string(idx), secretValue) || strings.Contains(string(idx), "line1") {
		t.Error("index file contains a secret value")
	}
	// No stray temp files.
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 {
		t.Errorf("data dir has %d entries, want 2", len(entries))
	}

	names, _ := s.Names("c1")
	if strings.Join(names, ",") != "private_key,token" {
		t.Errorf("Names = %v", names)
	}
	if err := s.DeleteAll("c1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get("c1", "token"); !errors.Is(err, ErrNotFound) {
		t.Errorf("after DeleteAll: %v", err)
	}
	vals, _ := os.ReadFile(filepath.Join(dir, ValueFile))
	if strings.Contains(string(vals), secretValue) {
		t.Error("deleted secret still in the secrets file")
	}
	if v, _ := s.Get("c2", "token"); v != "other-connection-value" {
		t.Error("DeleteAll removed another connection's secret")
	}
	if err := s.Delete("c1", "missing"); err != nil {
		t.Errorf("Delete missing: %v", err)
	}

	// A second Store on the same directory sees the same data.
	s2, _ := Open(dir, FileOnly)
	if v, _ := s2.Get("c2", "token"); v != "other-connection-value" {
		t.Error("reopen lost a secret")
	}
}

func TestPermissionsAreTightenedOnWrite(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes")
	}
	dir := t.TempDir()
	os.Chmod(dir, 0o755)
	os.WriteFile(filepath.Join(dir, ValueFile), []byte("{}"), 0o644)
	s, _ := Open(dir, FileOnly)
	if err := s.Set("c", "n", "v"); err != nil {
		t.Fatal(err)
	}
	if perm(t, dir) != 0o700 || perm(t, filepath.Join(dir, ValueFile)) != 0o600 {
		t.Errorf("modes not tightened: dir %o file %o", perm(t, dir), perm(t, filepath.Join(dir, ValueFile)))
	}
}

func TestKeyringBackend(t *testing.T) {
	keyring.MockInit()
	dir := t.TempDir()
	s, err := Open(dir, Auto)
	if err != nil {
		t.Fatal(err)
	}
	if s.Backend() != "keyring" {
		t.Fatalf("backend = %s, want keyring (mock)", s.Backend())
	}
	if err := s.Set("c1", "token", secretValue); err != nil {
		t.Fatal(err)
	}
	if v, err := keyring.Get(Service, "c1/token"); err != nil || v != secretValue {
		t.Fatalf("value not in keyring: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, ValueFile)); !os.IsNotExist(err) {
		t.Error("secrets file written although the keyring is in use")
	}
	if v, _ := s.Get("c1", "token"); v != secretValue {
		t.Error("Get from keyring failed")
	}
	if err := s.DeleteAll("c1"); err != nil {
		t.Fatal(err)
	}
	if _, err := keyring.Get(Service, "c1/token"); !errors.Is(err, keyring.ErrNotFound) {
		t.Error("DeleteAll left the value in the keyring")
	}
}

func TestKeyringErrorFallsBackAndNeverLeaksValue(t *testing.T) {
	keyring.MockInitWithError(errors.New("no keychain here"))
	dir := t.TempDir()
	s, err := Open(dir, Auto)
	if err != nil {
		t.Fatal(err)
	}
	if s.Backend() != "file" {
		t.Fatalf("backend = %s, want file when the keychain fails", s.Backend())
	}
	if err := s.Set("c1", "token", secretValue); err != nil {
		t.Fatal(err)
	}

	// Forced keyring with a failing keychain: the error names the secret
	// but not its value.
	k, _ := Open(t.TempDir(), KeyringOnly)
	err = k.Set("c1", "token", secretValue)
	if err == nil {
		t.Fatal("want an error")
	}
	if strings.Contains(err.Error(), secretValue) {
		t.Error("error contains the secret value")
	}
}

func TestEnvForcesFile(t *testing.T) {
	keyring.MockInit()
	t.Setenv(EnvMode, "file")
	s, _ := Open(t.TempDir(), Auto)
	if s.Backend() != "file" {
		t.Errorf("backend = %s", s.Backend())
	}
}

func TestCorruptFileErrorDoesNotQuoteContent(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, IndexFile), []byte(`{"c1":{"token":"file"}}`), 0o600)
	os.WriteFile(filepath.Join(dir, ValueFile), []byte(`{"c1/token": `+secretValue), 0o600)
	s, _ := Open(dir, FileOnly)
	_, err := s.Get("c1", "token")
	if err == nil || strings.Contains(err.Error(), "ghs_") {
		t.Errorf("err = %v", err)
	}
}
