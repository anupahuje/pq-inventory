// Package store is pq-inventory's local database: connections, collection
// runs with the assets and notes each one returned, and snapshots of the
// merged, classified findings over time. It is one SQLite file (pure Go
// driver, no cgo) readable only by the user who runs the server.
//
// Secrets are never stored here. Connection.Config holds non-secret
// settings only; tokens and private keys go through connector.Secrets.
package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite" // registers the "sqlite" driver

	"github.com/mvdmanish4/pq-inventory/internal/asset"
	"github.com/mvdmanish4/pq-inventory/internal/connector"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// FileName is the database file inside the data directory.
const FileName = "pq-inventory.db"

// ErrNotFound is returned when a connection or run does not exist.
var ErrNotFound = errors.New("store: not found")

// Store is the database handle. It is safe for concurrent use.
type Store struct {
	db   *sql.DB
	path string
}

// Open opens (and if needed creates) the database at path with mode 0600
// and applies pending migrations. The parent directory must exist.
func Open(path string) (*Store, error) {
	// Create the file ourselves so it never exists with wider permissions.
	// SQLite gives the -wal and -shm files the same mode as the main file.
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	f.Close()
	if err := os.Chmod(path, 0o600); err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(10000)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "synchronous(NORMAL)")
	// Deleted rows are overwritten with zeros, so that disconnecting a
	// source really removes what it found from the file.
	q.Add("_pragma", "secure_delete(1)")
	q.Set("_txlock", "immediate")
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?"+q.Encode())
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	s := &Store{db: db, path: path}
	if err := s.migrate(context.Background()); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Path returns the database file path.
func (s *Store) Path() string { return s.path }

// SchemaVersion returns the highest applied migration.
func (s *Store) SchemaVersion(ctx context.Context) (int, error) {
	var v sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&v)
	return int(v.Int64), err
}

// migrate applies embedded migrations (NNNN_name.sql) above the recorded
// version, each in its own transaction. Running it again is a no-op.
func (s *Store) migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at INTEGER NOT NULL)`); err != nil {
		return fmt.Errorf("store: migrations table: %w", err)
	}
	names, err := fs.Glob(migrationFS, "migrations/*.sql")
	if err != nil {
		return err
	}
	sort.Strings(names)
	cur, err := s.SchemaVersion(ctx)
	if err != nil {
		return fmt.Errorf("store: schema version: %w", err)
	}
	latest := 0
	for _, name := range names {
		base := filepath.Base(name)
		v, err := strconv.Atoi(strings.SplitN(base, "_", 2)[0])
		if err != nil {
			return fmt.Errorf("store: migration %s: name must start with a number", base)
		}
		if v > latest {
			latest = v
		}
		if v <= cur {
			continue
		}
		body, err := migrationFS.ReadFile(name)
		if err != nil {
			return err
		}
		err = s.tx(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, string(body)); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, name, applied_at) VALUES (?,?,?)`, v, base, ms(time.Now()))
			return err
		})
		if err != nil {
			return fmt.Errorf("store: migration %s: %w", base, err)
		}
	}
	if cur > latest {
		return fmt.Errorf("store: database schema version %d is newer than this build supports (%d); upgrade pq-inventory", cur, latest)
	}
	return nil
}

func (s *Store) tx(ctx context.Context, f func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := f(tx); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

func ms(t time.Time) int64 { return t.UnixMilli() }

func fromMS(v int64) time.Time { return time.UnixMilli(v).UTC() }

// NewID returns a random 16-hex-character id.
func NewID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // crypto/rand does not fail on supported platforms
	}
	return hex.EncodeToString(b[:])
}

// ---- connections ----

// SaveConnection inserts or updates a connection. An empty ID gets a new
// random one. Config must hold non-secret settings only.
func (s *Store) SaveConnection(ctx context.Context, c connector.Connection) (connector.Connection, error) {
	if c.Kind == "" {
		return c, errors.New("store: connection has no kind")
	}
	if c.ID == "" {
		c.ID = NewID()
	}
	if c.Config == nil {
		c.Config = map[string]string{}
	}
	cfg, err := json.Marshal(c.Config)
	if err != nil {
		return c, err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO connections(id, kind, name, config, created_at) VALUES (?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET kind=excluded.kind, name=excluded.name, config=excluded.config`,
		c.ID, c.Kind, c.Name, string(cfg), ms(time.Now()))
	if err != nil {
		return c, fmt.Errorf("store: save connection: %w", err)
	}
	return c, nil
}

func scanConn(sc interface{ Scan(...any) error }) (connector.Connection, error) {
	var c connector.Connection
	var cfg string
	if err := sc.Scan(&c.ID, &c.Kind, &c.Name, &cfg); err != nil {
		return c, err
	}
	if err := json.Unmarshal([]byte(cfg), &c.Config); err != nil {
		return c, fmt.Errorf("store: connection %s config: %w", c.ID, err)
	}
	if c.Config == nil {
		c.Config = map[string]string{}
	}
	return c, nil
}

// ListConnections returns every connection, oldest first.
func (s *Store) ListConnections(ctx context.Context) ([]connector.Connection, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, kind, name, config FROM connections ORDER BY rowid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []connector.Connection
	for rows.Next() {
		c, err := scanConn(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetConnection returns one connection or ErrNotFound.
func (s *Store) GetConnection(ctx context.Context, id string) (connector.Connection, error) {
	c, err := scanConn(s.db.QueryRowContext(ctx, `SELECT id, kind, name, config FROM connections WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrNotFound
	}
	return c, err
}

// DeleteConnection removes a connection with all its runs, assets and
// notes. Snapshots are kept: they are history, and the next snapshot no
// longer includes the connection. Deleting an unknown id is not an error.
func (s *Store) DeleteConnection(ctx context.Context, id string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		// Explicit deletes as well as ON DELETE CASCADE, so the purge does
		// not depend on the foreign_keys pragma being on.
		for _, q := range []string{
			`DELETE FROM run_assets WHERE run_id IN (SELECT id FROM runs WHERE conn_id=?)`,
			`DELETE FROM run_notes WHERE run_id IN (SELECT id FROM runs WHERE conn_id=?)`,
			`DELETE FROM runs WHERE conn_id=?`,
			`DELETE FROM connections WHERE id=?`,
		} {
			if _, err := tx.ExecContext(ctx, q, id); err != nil {
				return fmt.Errorf("store: delete connection: %w", err)
			}
		}
		return nil
	})
}

// ---- runs ----

// Run is one collection run of one connection.
type Run struct {
	ID         int64      `json:"id"`
	ConnID     string     `json:"conn_id"`
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	OK         bool       `json:"ok"`
	Error      string     `json:"error,omitempty"`
	Assets     int        `json:"assets"`
	Notes      int        `json:"notes"`
}

// BeginRun records that a run started and returns its id.
func (s *Store) BeginRun(ctx context.Context, connID string) (int64, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO runs(conn_id, started_at) VALUES (?,?)`, connID, ms(time.Now()))
	if err != nil {
		return 0, fmt.Errorf("store: begin run: %w", err)
	}
	return res.LastInsertId()
}

// FinishRun records the outcome of a run. On success (runErr nil) it stores
// the result's assets, notes and targets and drops the assets and notes of
// the connection's earlier runs: only the latest successful result is kept
// in full, earlier runs keep their counts. On failure it stores the error
// and the notes, and the previous successful result stays current.
//
// The caller must have removed secrets from res and runErr.
func (s *Store) FinishRun(ctx context.Context, runID int64, res connector.Result, runErr error) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var connID string
		if err := tx.QueryRowContext(ctx, `SELECT conn_id FROM runs WHERE id=?`, runID).Scan(&connID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound // the connection was deleted while it ran
			}
			return err
		}
		ok, errText := 1, ""
		if runErr != nil {
			ok, errText = 0, runErr.Error()
		}
		targets := []byte("[]")
		nAssets := 0
		if runErr == nil {
			if _, err := tx.ExecContext(ctx, `DELETE FROM run_assets WHERE run_id IN (SELECT id FROM runs WHERE conn_id=?)`, connID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM run_notes WHERE run_id IN (SELECT id FROM runs WHERE conn_id=? AND ok=1)`, connID); err != nil {
				return err
			}
			for i, a := range res.Assets {
				if a.ID == "" {
					a.Finalize()
				}
				b, err := json.Marshal(a)
				if err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, `INSERT INTO run_assets(run_id, seq, asset_id, asset) VALUES (?,?,?,?)`, runID, i, a.ID, string(b)); err != nil {
					return err
				}
			}
			nAssets = len(res.Assets)
			if len(res.Targets) > 0 {
				var err error
				if targets, err = json.Marshal(res.Targets); err != nil {
					return err
				}
			}
		}
		// Notes of failed runs are kept until the next finished run.
		if _, err := tx.ExecContext(ctx, `DELETE FROM run_notes WHERE run_id IN (SELECT id FROM runs WHERE conn_id=? AND ok=0)`, connID); err != nil {
			return err
		}
		for i, n := range res.Notes {
			b, err := json.Marshal(n)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO run_notes(run_id, seq, note) VALUES (?,?,?)`, runID, i, string(b)); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `UPDATE runs SET finished_at=?, ok=?, error=?, assets=?, notes=?, targets=? WHERE id=?`,
			ms(time.Now()), ok, errText, nAssets, len(res.Notes), string(targets), runID)
		if err != nil {
			return err
		}
		// Keep the run log bounded: the last 200 runs per connection.
		_, err = tx.ExecContext(ctx, `DELETE FROM runs WHERE conn_id=? AND id NOT IN (SELECT id FROM runs WHERE conn_id=? ORDER BY id DESC LIMIT 200)
			AND id NOT IN (SELECT MAX(id) FROM runs WHERE conn_id=? AND ok=1)`, connID, connID, connID)
		return err
	})
}

// AbandonRuns marks runs that never finished (the process stopped mid-run)
// as failed. Call it once at startup.
func (s *Store) AbandonRuns(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `UPDATE runs SET finished_at=?, ok=0, error='interrupted: the server stopped during this run' WHERE finished_at IS NULL`, ms(time.Now()))
	return err
}

func scanRun(sc interface{ Scan(...any) error }) (Run, error) {
	var r Run
	var started int64
	var finished sql.NullInt64
	var ok int
	if err := sc.Scan(&r.ID, &r.ConnID, &started, &finished, &ok, &r.Error, &r.Assets, &r.Notes); err != nil {
		return r, err
	}
	r.StartedAt, r.OK = fromMS(started), ok == 1
	if finished.Valid {
		t := fromMS(finished.Int64)
		r.FinishedAt = &t
	}
	return r, nil
}

const runCols = `id, conn_id, started_at, finished_at, ok, error, assets, notes`

// LastRun returns the most recent run of a connection, finished or not.
// The bool is false when it has never run.
func (s *Store) LastRun(ctx context.Context, connID string) (Run, bool, error) {
	r, err := scanRun(s.db.QueryRowContext(ctx, `SELECT `+runCols+` FROM runs WHERE conn_id=? ORDER BY id DESC LIMIT 1`, connID))
	if errors.Is(err, sql.ErrNoRows) {
		return r, false, nil
	}
	return r, err == nil, err
}

// Runs returns a connection's most recent runs, newest first.
func (s *Store) Runs(ctx context.Context, connID string, limit int) ([]Run, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+runCols+` FROM runs WHERE conn_id=? ORDER BY id DESC LIMIT ?`, connID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Run
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Latest is the result of a connection's last successful run.
type Latest struct {
	Run     Run
	Assets  []asset.CryptoAsset
	Notes   []asset.Note
	Targets []connector.Target
}

// LatestAssets returns the result of the connection's last successful run.
// The bool is false when it has no successful run yet.
func (s *Store) LatestAssets(ctx context.Context, connID string) (Latest, bool, error) {
	var l Latest
	var targets string
	row := s.db.QueryRowContext(ctx, `SELECT `+runCols+`, targets FROM runs WHERE conn_id=? AND ok=1 ORDER BY id DESC LIMIT 1`, connID)
	r, err := scanRun(scanExtra{row, &targets})
	if errors.Is(err, sql.ErrNoRows) {
		return l, false, nil
	}
	if err != nil {
		return l, false, err
	}
	l.Run = r
	if err := json.Unmarshal([]byte(targets), &l.Targets); err != nil {
		return l, false, fmt.Errorf("store: run %d targets: %w", r.ID, err)
	}
	if err := s.jsonRows(ctx, `SELECT asset FROM run_assets WHERE run_id=? ORDER BY seq`, r.ID, func(b []byte) error {
		var a asset.CryptoAsset
		if err := json.Unmarshal(b, &a); err != nil {
			return err
		}
		l.Assets = append(l.Assets, a)
		return nil
	}); err != nil {
		return l, false, err
	}
	if l.Notes, err = s.runNotes(ctx, r.ID); err != nil {
		return l, false, err
	}
	return l, true, nil
}

// RunNotes returns the notes stored for the connection's most recent
// finished run, successful or not.
func (s *Store) RunNotes(ctx context.Context, connID string) ([]asset.Note, error) {
	var id int64
	err := s.db.QueryRowContext(ctx, `SELECT id FROM runs WHERE conn_id=? AND finished_at IS NOT NULL ORDER BY id DESC LIMIT 1`, connID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return s.runNotes(ctx, id)
}

func (s *Store) runNotes(ctx context.Context, runID int64) ([]asset.Note, error) {
	var out []asset.Note
	err := s.jsonRows(ctx, `SELECT note FROM run_notes WHERE run_id=? ORDER BY seq`, runID, func(b []byte) error {
		var n asset.Note
		if err := json.Unmarshal(b, &n); err != nil {
			return err
		}
		out = append(out, n)
		return nil
	})
	return out, err
}

// scanExtra scans the run columns followed by extra destinations.
type scanExtra struct {
	row   *sql.Row
	extra any
}

func (s scanExtra) Scan(dest ...any) error { return s.row.Scan(append(dest, s.extra)...) }

func (s *Store) jsonRows(ctx context.Context, q string, arg any, f func([]byte) error) error {
	rows, err := s.db.QueryContext(ctx, q, arg)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var b string
		if err := rows.Scan(&b); err != nil {
			return err
		}
		if err := f([]byte(b)); err != nil {
			return err
		}
	}
	return rows.Err()
}

// ---- snapshots ----

// Snapshot is the merged, classified state of every connection at one
// time. Report is the full report JSON, Summary a small JSON object for
// trend lines, Changes the JSON list of differences from the snapshot
// before it. The store treats all three as opaque.
type Snapshot struct {
	ID      int64           `json:"id"`
	At      time.Time       `json:"at"`
	Summary json.RawMessage `json:"summary"`
	Report  json.RawMessage `json:"report,omitempty"`
	Changes json.RawMessage `json:"changes,omitempty"`
}

// MaxSnapshots bounds history. Older snapshots are dropped on save.
const MaxSnapshots = 1500

// KeepReports is how many of the newest snapshots keep their report body.
const KeepReports = 20

// SaveSnapshot stores a snapshot and returns its id.
func (s *Store) SaveSnapshot(ctx context.Context, sn Snapshot) (int64, error) {
	if sn.At.IsZero() {
		sn.At = time.Now()
	}
	if len(sn.Summary) == 0 {
		sn.Summary = json.RawMessage("{}")
	}
	if len(sn.Changes) == 0 {
		sn.Changes = json.RawMessage("[]")
	}
	if !json.Valid(sn.Report) || !json.Valid(sn.Summary) || !json.Valid(sn.Changes) {
		return 0, errors.New("store: snapshot is not valid JSON")
	}
	var id int64
	err := s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO snapshots(at, summary, report, changes) VALUES (?,?,?,?)`,
			ms(sn.At), string(sn.Summary), string(sn.Report), string(sn.Changes))
		if err != nil {
			return err
		}
		if id, err = res.LastInsertId(); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `DELETE FROM snapshots WHERE id <= ?`, id-MaxSnapshots); err != nil {
			return err
		}
		// Only recent snapshots keep the full report; older ones keep the
		// summary and the change list, which is what history needs.
		_, err = tx.ExecContext(ctx, `UPDATE snapshots SET report='{}' WHERE id <= ? AND report <> '{}'`, id-KeepReports)
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("store: save snapshot: %w", err)
	}
	return id, nil
}

// Snapshots returns the most recent snapshots, newest first, without the
// report body (use LatestSnapshot for that). limit <= 0 means all.
func (s *Store) Snapshots(ctx context.Context, limit int) ([]Snapshot, error) {
	if limit <= 0 {
		limit = MaxSnapshots
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, at, summary, changes FROM snapshots ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Snapshot
	for rows.Next() {
		var sn Snapshot
		var at int64
		var sum, ch string
		if err := rows.Scan(&sn.ID, &at, &sum, &ch); err != nil {
			return nil, err
		}
		sn.At, sn.Summary, sn.Changes = fromMS(at), json.RawMessage(sum), json.RawMessage(ch)
		out = append(out, sn)
	}
	return out, rows.Err()
}

// LatestSnapshot returns the newest snapshot with its report. The bool is
// false when there is none.
func (s *Store) LatestSnapshot(ctx context.Context) (Snapshot, bool, error) {
	var sn Snapshot
	var at int64
	var sum, rep, ch string
	err := s.db.QueryRowContext(ctx, `SELECT id, at, summary, report, changes FROM snapshots ORDER BY id DESC LIMIT 1`).Scan(&sn.ID, &at, &sum, &rep, &ch)
	if errors.Is(err, sql.ErrNoRows) {
		return sn, false, nil
	}
	if err != nil {
		return sn, false, err
	}
	sn.At, sn.Summary, sn.Report, sn.Changes = fromMS(at), json.RawMessage(sum), json.RawMessage(rep), json.RawMessage(ch)
	return sn, true, nil
}

// PurgeReports empties the report body and change list of every stored
// snapshot, keeping times and summaries. The server calls it when a
// connection is disconnected, so that no asset of that connection stays
// in the database; the trend line survives.
func (s *Store) PurgeReports(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `UPDATE snapshots SET report='{}', changes='[]'`)
	return err
}
