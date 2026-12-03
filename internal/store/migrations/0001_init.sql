-- pq-inventory local store, schema version 1.
-- Secrets never live here: they are in the OS keychain or the secrets file.

CREATE TABLE connections (
    id         TEXT PRIMARY KEY,
    kind       TEXT NOT NULL,
    name       TEXT NOT NULL,
    config     TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL
);

CREATE TABLE runs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    conn_id     TEXT NOT NULL REFERENCES connections(id) ON DELETE CASCADE,
    started_at  INTEGER NOT NULL,
    finished_at INTEGER,
    ok          INTEGER NOT NULL DEFAULT 0,
    error       TEXT NOT NULL DEFAULT '',
    assets      INTEGER NOT NULL DEFAULT 0,
    notes       INTEGER NOT NULL DEFAULT 0,
    targets     TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX runs_conn ON runs(conn_id, id);

CREATE TABLE run_assets (
    run_id   INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    seq      INTEGER NOT NULL,
    asset_id TEXT NOT NULL,
    asset    TEXT NOT NULL,
    PRIMARY KEY (run_id, seq)
);

CREATE TABLE run_notes (
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    seq    INTEGER NOT NULL,
    note   TEXT NOT NULL,
    PRIMARY KEY (run_id, seq)
);

CREATE TABLE snapshots (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    at      INTEGER NOT NULL,
    summary TEXT NOT NULL,
    report  TEXT NOT NULL,
    changes TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX snapshots_at ON snapshots(at);
