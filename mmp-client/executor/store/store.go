// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package store is the executor's SQLite state (LLD Client 5.7): WAL, synchronous=FULL, one connection, so every
// write transaction holds the database's single write lock (the "same write lock" of 5.4 and 5.5). Slice 1 creates
// the tables of 5.7 it uses and the ones authorization reads (revoked_items, empty until slice 5).
//
// Driver: github.com/ncruces/go-sqlite3 (MIT; SQLite compiled to WebAssembly and run by wazero, Apache-2.0), pure
// Go, no cgo. LLD Client 1.1 names modernc.org/sqlite; see docs/dependencies.md.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	_ "github.com/ncruces/go-sqlite3/driver"
	_ "github.com/ncruces/go-sqlite3/embed"
)

// SchemaVersion is this binary's schema; MinReaderVersion the oldest reader that can use it (R137).
//
// Expand/contract (LLD Client 5.7, R137): Open runs only expanding migrations (new tables, nullable columns), which
// leave min_reader_version alone, so the previous binary still reads the database after a rollback. A contracting
// migration (drop, rename, re-encode) is listed in contracting and runs only from Contract, which the executor calls
// once an update is confirmed (or when none is in progress); it raises min_reader_version.
//
// Version 2 (slice 7, expanding): staged_artifacts. Version 3 (slice 10, expanding): standing_usage, log_cursors.
// Version 4 (slice 12, expanding): job_outcomes, agent_keys.
const (
	SchemaVersion    = 4
	MinReaderVersion = 1
)

// contracting migrations: none yet. Each raises min_reader_version to its version.
var contracting = []struct {
	Version int
	Stmts   []string
}{}

var schema = []string{
	`CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS objects (type TEXT PRIMARY KEY, version INTEGER NOT NULL, digest TEXT NOT NULL,
		envelope BLOB NOT NULL, installed_at INTEGER NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS catalog_pending (generation INTEGER PRIMARY KEY, envelope BLOB NOT NULL, missing TEXT NOT NULL,
		received_at INTEGER NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS catalog_items (digest TEXT PRIMARY KEY, kind TEXT NOT NULL, item_id TEXT NOT NULL,
		version TEXT NOT NULL, envelope BLOB NOT NULL, state TEXT NOT NULL, effective_risk TEXT NOT NULL, valid INTEGER NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS revocation_envelopes (digest TEXT PRIMARY KEY, revocation_seq INTEGER NOT NULL,
		checkpoint_set TEXT, part INTEGER, envelope BLOB NOT NULL, installed_at INTEGER NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS revoked_items (kind TEXT NOT NULL, ref TEXT NOT NULL, first_seq INTEGER NOT NULL,
		PRIMARY KEY (kind, ref))`,
	`CREATE TABLE IF NOT EXISTS risk_history (task_id TEXT PRIMARY KEY, risk TEXT NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS webauthn_counters (key_id TEXT PRIMARY KEY, counter INTEGER NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS jobs (job_id TEXT PRIMARY KEY, job_digest TEXT NOT NULL, run_id TEXT NOT NULL,
		task_digest TEXT NOT NULL, envelope BLOB NOT NULL, approvals BLOB, batch_proof BLOB, standing BLOB,
		not_before INTEGER NOT NULL, not_after INTEGER NOT NULL, state TEXT NOT NULL, refusal TEXT,
		received_at INTEGER NOT NULL, started_at INTEGER, finished_at INTEGER, unit_or_pid TEXT, boot_id TEXT, boot_time INTEGER)`,
	`CREATE INDEX IF NOT EXISTS jobs_state ON jobs (state, not_before)`,
	// v2: artifacts handed over by the agent and verified (Windows, LLD Client 4.4).
	`CREATE TABLE IF NOT EXISTS staged_artifacts (job_id TEXT PRIMARY KEY, path TEXT NOT NULL, sha256 TEXT NOT NULL,
		size INTEGER NOT NULL, staged_at INTEGER NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS outbox (seq INTEGER PRIMARY KEY AUTOINCREMENT, type TEXT NOT NULL, ref TEXT NOT NULL,
		bytes INTEGER NOT NULL, envelope BLOB NOT NULL, created_at INTEGER NOT NULL, state TEXT NOT NULL DEFAULT 'pending',
		attempts INTEGER NOT NULL DEFAULT 0, next_try_at INTEGER NOT NULL DEFAULT 0, last_error TEXT)`,
	// v3: jobs started per standing approval and UTC day (Common 9, D13).
	`CREATE TABLE IF NOT EXISTS standing_usage (standing_id TEXT NOT NULL, day TEXT NOT NULL, count INTEGER NOT NULL,
		PRIMARY KEY (standing_id, day))`,
	// v3: the log collector's position per source (journald cursor, Windows channel record ID; LLD Client 5.7).
	`CREATE TABLE IF NOT EXISTS log_cursors (source TEXT PRIMARY KEY, cursor TEXT NOT NULL)`,
	// v4: the executor's own outcome of finished jobs that have one (wua.install), read by after_job (N232, slice 12).
	`CREATE TABLE IF NOT EXISTS job_outcomes (job_id TEXT PRIMARY KEY, outcome TEXT NOT NULL)`,
	// v4: the CNG keys this executor created for the Windows agent's TLS identity (N173): provider, storage (tpm or
	// software) and the base64url SPKI, which STATUS.key_storage is checked against (N149).
	`CREATE TABLE IF NOT EXISTS agent_keys (name TEXT PRIMARY KEY, provider TEXT NOT NULL, storage TEXT NOT NULL,
		spki TEXT NOT NULL, created_at INTEGER NOT NULL)`,
}

// ErrCorrupt means the state failed its integrity check or is too new for this binary: fail closed (5.1, D10).
var ErrCorrupt = errors.New("store: state database corrupt or unreadable by this version (W_STATE_CORRUPT)")

// Store wraps the database.
type Store struct {
	DB *sql.DB
}

// Open opens (creating) state.db in dir, runs PRAGMA quick_check and the migrations.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	dsn := "file:" + filepath.Join(dir, "state.db") +
		"?_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_pragma=busy_timeout(10000)&_pragma=foreign_keys(1)&_txlock=immediate"
	d, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, err
	}
	d.SetMaxOpenConns(1)
	var qc string
	if err := d.QueryRow("PRAGMA quick_check").Scan(&qc); err != nil || qc != "ok" {
		d.Close()
		return nil, fmt.Errorf("%w: %v %s", ErrCorrupt, err, qc)
	}
	s := &Store{DB: d}
	if err := s.migrate(); err != nil {
		d.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) migrate() error {
	return s.Tx(context.Background(), func(tx *sql.Tx) error {
		for _, q := range schema {
			if _, err := tx.Exec(q); err != nil {
				return err
			}
		}
		v, err := Meta(tx, "schema_version")
		if err != nil {
			return err
		}
		if v == "" {
			if err := SetMeta(tx, "schema_version", strconv.Itoa(SchemaVersion)); err != nil {
				return err
			}
			return SetMeta(tx, "min_reader_version", strconv.Itoa(MinReaderVersion))
		}
		mr, _ := Meta(tx, "min_reader_version")
		if n, _ := strconv.Atoi(mr); n > SchemaVersion {
			return ErrCorrupt
		}
		// An older database is expanded to this version; a newer one (written by a later binary before a rollback)
		// keeps its schema_version: its min_reader_version says this binary can still use it.
		if n, _ := strconv.Atoi(v); n < SchemaVersion {
			return SetMeta(tx, "schema_version", strconv.Itoa(SchemaVersion))
		}
		return nil
	})
}

// Contract runs the contracting migrations not applied yet (5.7, R137). Call it only when no update is waiting for
// confirmation.
func (s *Store) Contract() error {
	return s.Tx(context.Background(), func(tx *sql.Tx) error {
		done, err := MetaInt(tx, "contracted_version")
		if err != nil {
			return err
		}
		for _, m := range contracting {
			if int64(m.Version) <= done {
				continue
			}
			for _, q := range m.Stmts {
				if _, err := tx.Exec(q); err != nil {
					return err
				}
			}
			if err := SetMeta(tx, "contracted_version", strconv.Itoa(m.Version)); err != nil {
				return err
			}
			if err := SetMeta(tx, "min_reader_version", strconv.Itoa(m.Version)); err != nil {
				return err
			}
		}
		return nil
	})
}

// Close closes the database.
func (s *Store) Close() error { return s.DB.Close() }

// Tx runs f in one write transaction (BEGIN IMMEDIATE) and commits with synchronous=FULL.
func (s *Store) Tx(ctx context.Context, f func(*sql.Tx) error) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := f(tx); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// Q is *sql.DB or *sql.Tx.
type Q interface {
	QueryRow(q string, args ...any) *sql.Row
	Query(q string, args ...any) (*sql.Rows, error)
	Exec(q string, args ...any) (sql.Result, error)
}

// Meta reads a meta value ("" when absent).
func Meta(q Q, key string) (string, error) {
	var v string
	err := q.QueryRow("SELECT value FROM meta WHERE key = ?", key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// MetaInt reads an integer meta value (0 when absent).
func MetaInt(q Q, key string) (int64, error) {
	v, err := Meta(q, key)
	if err != nil || v == "" {
		return 0, err
	}
	return strconv.ParseInt(v, 10, 64)
}

// SetMeta writes a meta value.
func SetMeta(q Q, key, value string) error {
	_, err := q.Exec("INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value", key, value)
	return err
}

// NextSeq raises and returns a per-type sequence (D7).
func NextSeq(q Q, key string) (int64, error) {
	n, err := MetaInt(q, key)
	if err != nil {
		return 0, err
	}
	n++
	return n, SetMeta(q, key, strconv.FormatInt(n, 10))
}

// Object returns the installed object of a type: version and envelope (0, nil when none).
func Object(q Q, typ string) (int64, []byte, error) {
	var v int64
	var env []byte
	err := q.QueryRow("SELECT version, envelope FROM objects WHERE type = ?", typ).Scan(&v, &env)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, nil
	}
	return v, env, err
}
