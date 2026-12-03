// Package secrets stores per-connection secrets (a GitHub App private key,
// a token) outside the database. It implements connector.Secrets.
//
// Values go to the OS keychain (macOS Keychain, Windows Credential Manager,
// the Secret Service on Linux) when one answers, and otherwise to a JSON
// file with mode 0600 in the data directory (mode 0700). A value the
// keychain refuses (too large) also goes to the file.
//
// A small index file records which secret names exist for each connection
// and where each lives, so that disconnecting can delete all of them. The
// index holds names only, never values. Nothing in this package logs or
// returns a secret value in an error.
package secrets

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"github.com/zalando/go-keyring"
)

// Service is the keychain service name.
const Service = "pq-inventory"

// File names inside the data directory.
const (
	IndexFile = "secrets-index.json"
	ValueFile = "secrets.json"
)

// ErrNotFound is returned by Get when the secret does not exist.
var ErrNotFound = errors.New("secrets: not found")

// Backend names, as recorded in the index.
const (
	backendKeyring = "keyring"
	backendFile    = "file"
)

// Store implements connector.Secrets.
type Store struct {
	dir        string
	useKeyring bool

	mu sync.Mutex
}

// Mode selects where Open stores values.
type Mode string

const (
	// Auto uses the keychain when a probe write succeeds, else the file.
	Auto Mode = "auto"
	// FileOnly never touches the keychain.
	FileOnly Mode = "file"
	// KeyringOnly skips the probe and uses the keychain.
	KeyringOnly Mode = "keyring"
)

// EnvMode is an environment variable that overrides Auto: set it to "file"
// to keep secrets in the 0600 file even when a keychain is available (for
// example on a server where the keychain is locked when nobody is logged in).
const EnvMode = "PQ_INVENTORY_SECRETS"

// Open returns a Store rooted at the data directory, creating it with mode
// 0700 if needed.
func Open(dir string, mode Mode) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("secrets: %w", err)
	}
	if mode == "" || mode == Auto {
		mode = Auto
		if v := Mode(os.Getenv(EnvMode)); v == FileOnly || v == KeyringOnly {
			mode = v
		}
	}
	s := &Store{dir: dir}
	switch mode {
	case KeyringOnly:
		s.useKeyring = true
	case Auto:
		s.useKeyring = probeKeyring()
	case FileOnly:
	default:
		return nil, fmt.Errorf("secrets: unknown mode %q (use auto, file or keyring)", mode)
	}
	return s, nil
}

// Backend says where new values go: "keyring" or "file".
func (s *Store) Backend() string {
	if s.useKeyring {
		return backendKeyring
	}
	return backendFile
}

// probeKeyring checks that the keychain accepts a write, a read and a
// delete. The probe value is a constant, not a secret.
func probeKeyring() bool {
	const user = "probe"
	if err := keyring.Set(Service, user, "ok"); err != nil {
		return false
	}
	v, err := keyring.Get(Service, user)
	_ = keyring.Delete(Service, user)
	return err == nil && v == "ok"
}

func account(connID, name string) string { return connID + "/" + name }

// index maps connection id -> secret name -> backend.
type index map[string]map[string]string

func (s *Store) readJSON(name string, v any) error {
	data, err := os.ReadFile(filepath.Join(s.dir, name))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("secrets: read %s: %w", name, err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		// Do not wrap err: a JSON syntax error can quote file content.
		return fmt.Errorf("secrets: %s is not valid JSON", name)
	}
	return nil
}

// writeJSON replaces a file atomically with mode 0600.
func (s *Store) writeJSON(name string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return errors.New("secrets: encode " + name)
	}
	if err := os.Chmod(s.dir, 0o700); err != nil {
		return fmt.Errorf("secrets: %w", err)
	}
	tmp, err := os.CreateTemp(s.dir, name+".tmp-*") // CreateTemp uses mode 0600
	if err != nil {
		return fmt.Errorf("secrets: %w", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("secrets: write %s: %w", name, err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("secrets: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("secrets: write %s: %w", name, err)
	}
	if err := os.Rename(tmp.Name(), filepath.Join(s.dir, name)); err != nil {
		return fmt.Errorf("secrets: %w", err)
	}
	return nil
}

func (s *Store) loadIndex() (index, error) {
	idx := index{}
	err := s.readJSON(IndexFile, &idx)
	return idx, err
}

func (s *Store) loadValues() (map[string]string, error) {
	vals := map[string]string{}
	err := s.readJSON(ValueFile, &vals)
	return vals, err
}

// Set stores a secret, replacing any earlier value.
func (s *Store) Set(connID, name, value string) error {
	if connID == "" || name == "" {
		return errors.New("secrets: connection id and name are required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	idx, err := s.loadIndex()
	if err != nil {
		return err
	}
	prev := idx[connID][name]
	backend := backendFile
	if s.useKeyring {
		// keyring errors are not wrapped: they never need the value, and
		// this keeps it that way whatever the platform library does.
		if err := keyring.Set(Service, account(connID, name), value); err == nil {
			backend = backendKeyring
		} else if !errors.Is(err, keyring.ErrSetDataTooBig) {
			return fmt.Errorf("secrets: the OS keychain refused to store %q (set %s=file to use the secrets file instead)", name, EnvMode)
		}
	}
	if backend == backendFile {
		vals, err := s.loadValues()
		if err != nil {
			return err
		}
		vals[account(connID, name)] = value
		if err := s.writeJSON(ValueFile, vals); err != nil {
			return err
		}
	}
	if prev != "" && prev != backend {
		s.remove(prev, connID, name) // the old copy in the other backend
	}
	if idx[connID] == nil {
		idx[connID] = map[string]string{}
	}
	idx[connID][name] = backend
	return s.writeJSON(IndexFile, idx)
}

// Get returns a secret or ErrNotFound.
func (s *Store) Get(connID, name string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx, err := s.loadIndex()
	if err != nil {
		return "", err
	}
	switch idx[connID][name] {
	case backendKeyring:
		v, err := keyring.Get(Service, account(connID, name))
		if errors.Is(err, keyring.ErrNotFound) {
			return "", ErrNotFound
		}
		if err != nil {
			return "", fmt.Errorf("secrets: the OS keychain could not return %q (is it locked?)", name)
		}
		return v, nil
	case backendFile:
		vals, err := s.loadValues()
		if err != nil {
			return "", err
		}
		v, ok := vals[account(connID, name)]
		if !ok {
			return "", ErrNotFound
		}
		return v, nil
	}
	return "", ErrNotFound
}

// remove deletes one value from one backend. Missing values are fine.
func (s *Store) remove(backend, connID, name string) error {
	switch backend {
	case backendKeyring:
		if err := keyring.Delete(Service, account(connID, name)); err != nil && !errors.Is(err, keyring.ErrNotFound) {
			return fmt.Errorf("secrets: the OS keychain could not delete %q", name)
		}
	case backendFile:
		vals, err := s.loadValues()
		if err != nil {
			return err
		}
		if _, ok := vals[account(connID, name)]; ok {
			delete(vals, account(connID, name))
			return s.writeJSON(ValueFile, vals)
		}
	}
	return nil
}

// Delete removes one secret. Deleting a missing secret is not an error.
func (s *Store) Delete(connID, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx, err := s.loadIndex()
	if err != nil {
		return err
	}
	backend, ok := idx[connID][name]
	if !ok {
		return nil
	}
	if err := s.remove(backend, connID, name); err != nil {
		return err
	}
	delete(idx[connID], name)
	if len(idx[connID]) == 0 {
		delete(idx, connID)
	}
	return s.writeJSON(IndexFile, idx)
}

// Names lists the secret names stored for a connection, sorted.
func (s *Store) Names(connID string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx, err := s.loadIndex()
	if err != nil {
		return nil, err
	}
	var out []string
	for n := range idx[connID] {
		out = append(out, n)
	}
	sort.Strings(out)
	return out, nil
}

// DeleteAll removes every secret of a connection. It keeps going after an
// error so that as much as possible is removed, and returns the first one.
func (s *Store) DeleteAll(connID string) error {
	names, err := s.Names(connID)
	if err != nil {
		return err
	}
	var first error
	for _, n := range names {
		if err := s.Delete(connID, n); err != nil && first == nil {
			first = err
		}
	}
	return first
}
