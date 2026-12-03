package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/mvdmanish4/pq-inventory/internal/dashboard"
	"github.com/mvdmanish4/pq-inventory/internal/report"
	"github.com/mvdmanish4/pq-inventory/internal/store"
)

// ErrNoData is returned by OpenReader when the data directory has no
// database yet: pq-inventory serve has never run there.
var ErrNoData = errors.New("no pq-inventory database yet")

// Reader reads the inventory a running (or stopped) server keeps in its
// data directory. It never starts scans, changes connections or reads
// secrets. pq-inventory mcp uses it.
type Reader struct {
	s *Server
}

// OpenReader opens the database in dataDir. It does not create one.
func OpenReader(dataDir string) (*Reader, error) {
	path := filepath.Join(dataDir, store.FileName)
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w in %s", ErrNoData, dataDir)
	} else if err != nil {
		return nil, err
	}
	st, err := store.Open(path)
	if err != nil {
		return nil, err
	}
	return &Reader{s: &Server{DataDir: dataDir, store: st}}, nil
}

// Close closes the database.
func (r *Reader) Close() error { return r.s.store.Close() }

// Current is the latest snapshot's report, nil before the first scan.
func (r *Reader) Current(ctx context.Context) (*report.Report, error) { return r.s.Current(ctx) }

// Changes returns recent differences between snapshots, newest first.
func (r *Reader) Changes(ctx context.Context, limit int) ([]dashboard.Change, error) {
	return r.s.Changes(ctx, limit)
}

// Connections lists the connections with their last run. Whether a run
// is in progress is only known to the server process, so Running is false.
func (r *Reader) Connections(ctx context.Context) ([]dashboard.ConnectionStatus, error) {
	return r.s.Connections(ctx)
}
