// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package db opens the MariaDB connection pool and applies the embedded migrations (LLD Server 3.5, 4).
package db

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql" // MPL-2.0
)

//go:embed migrations/*.sql
var migrations embed.FS

// Open connects with READ COMMITTED isolation, strict SQL mode (LLD Server 3.5) and the session time zone UTC. dsn is a go-sql-driver DSN
// without parameters, e.g. "mmp:secret@tcp(127.0.0.1:3306)/mmp". The pool runs one statement per query: no
// multiStatements, and interpolateParams stays at its default (false), so parameters always go to the server as
// prepared-statement arguments. Only Migrate uses multi-statement connections.
func Open(dsn string) (*sql.DB, error) {
	d, err := open(dsn, false)
	if err != nil {
		return nil, err
	}
	d.SetConnMaxLifetime(5 * time.Minute)
	d.SetMaxOpenConns(32)
	return d, nil
}

func open(dsn string, multi bool) (*sql.DB, error) {
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	// Every DATETIME is UTC (fix-cert-times): the session time zone is +00:00, so NOW(6) and UNIX_TIMESTAMP() don't
	// depend on the database host's zone, and loc=UTC makes the driver send Go times in UTC as well.
	dsn += sep + "tx_isolation=%27READ-COMMITTED%27&sql_mode=%27STRICT_ALL_TABLES,NO_ZERO_DATE,NO_ENGINE_SUBSTITUTION%27&charset=utf8mb4&collation=utf8mb4_bin" +
		"&time_zone=%27%2B00%3A00%27&loc=UTC"
	if multi {
		dsn += "&multiStatements=true"
	}
	d, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := d.PingContext(ctx); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

type migration struct {
	version int
	name    string
	sql     string
}

func list() ([]migration, error) {
	ents, err := fs.ReadDir(migrations, "migrations")
	if err != nil {
		return nil, err
	}
	var out []migration
	for _, e := range ents {
		n, err := strconv.Atoi(strings.SplitN(e.Name(), "_", 2)[0])
		if err != nil {
			return nil, fmt.Errorf("db: migration name %s", e.Name())
		}
		b, err := migrations.ReadFile("migrations/" + e.Name())
		if err != nil {
			return nil, err
		}
		out = append(out, migration{n, e.Name(), string(b)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].version < out[j].version })
	return out, nil
}

// Version is the schema version this binary needs.
func Version() int {
	ms, _ := list()
	if len(ms) == 0 {
		return 0
	}
	return ms[len(ms)-1].version
}

// Migrate applies the pending migrations under the advisory lock mmp_migrate (LLD Server 4.5). It opens its own
// short-lived connection with multiStatements, since a migration file holds several statements, and closes it after
// the lock is released; the normal pool (Open) never allows stacked statements. MariaDB commits DDL implicitly, so
// each file is applied and then recorded; a failed file leaves the version unchanged.
func Migrate(ctx context.Context, dsn string) error {
	d, err := open(dsn, true)
	if err != nil {
		return err
	}
	defer d.Close() // runs after the deferred RELEASE_LOCK and conn.Close below
	d.SetMaxOpenConns(1)
	conn, err := d.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	var got sql.NullInt64
	if err := conn.QueryRowContext(ctx, "SELECT GET_LOCK('mmp_migrate', 30)").Scan(&got); err != nil || got.Int64 != 1 {
		return fmt.Errorf("db: migration lock not acquired: %v", err)
	}
	defer conn.ExecContext(context.Background(), "SELECT RELEASE_LOCK('mmp_migrate')")
	if _, err := conn.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_version (version INT NOT NULL PRIMARY KEY,
		name VARCHAR(255) NOT NULL, applied_at DATETIME(6) NOT NULL) ENGINE=InnoDB`); err != nil {
		return err
	}
	cur, err := current(ctx, conn)
	if err != nil {
		return err
	}
	ms, err := list()
	if err != nil {
		return err
	}
	for _, m := range ms {
		if m.version <= cur {
			continue
		}
		if _, err := conn.ExecContext(ctx, m.sql); err != nil {
			return fmt.Errorf("db: migration %s: %w", m.name, err)
		}
		if _, err := conn.ExecContext(ctx, "INSERT INTO schema_version (version, name, applied_at) VALUES (?, ?, NOW(6))", m.version, m.name); err != nil {
			return err
		}
	}
	return nil
}

type querier interface {
	QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row
}

func current(ctx context.Context, q querier) (int, error) {
	var v sql.NullInt64
	if err := q.QueryRowContext(ctx, "SELECT MAX(version) FROM schema_version").Scan(&v); err != nil {
		return 0, err
	}
	return int(v.Int64), nil
}

// CheckVersion refuses to run against a schema other than the binary's (LLD Server 4.5).
func CheckVersion(ctx context.Context, d *sql.DB) error {
	v, err := current(ctx, d)
	if err != nil {
		return fmt.Errorf("db: schema version unknown (run mmp-server migrate): %w", err)
	}
	if v != Version() {
		return fmt.Errorf("db: schema version %d, binary needs %d (run mmp-server migrate)", v, Version())
	}
	return nil
}

// Tx runs f in a transaction and commits it, or rolls back on error. A transaction InnoDB rolled back for a deadlock
// or a lock wait timeout is run again, up to three times (N182): f must not have effects outside the transaction.
func Tx(ctx context.Context, d *sql.DB, f func(*sql.Tx) error) error {
	for attempt := 0; ; attempt++ {
		err := tx(ctx, d, f)
		var me *mysql.MySQLError
		// InnoDB deadlock (1213) or lock wait timeout (1205): the transaction was rolled back; run it again (N182).
		if attempt < 3 && errors.As(err, &me) && (me.Number == 1213 || me.Number == 1205) {
			continue
		}
		return err
	}
}

func tx(ctx context.Context, d *sql.DB, f func(*sql.Tx) error) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := f(tx); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// ErrNotFound is returned by lookups that find nothing.
var ErrNotFound = errors.New("db: not found")

// Change inserts a change_log row in the caller's transaction (LLD Server 5.4). deviceID "" means global.
func Change(ctx context.Context, tx *sql.Tx, deviceID, kind string) error {
	scope, dev := "global", sql.NullString{}
	if deviceID != "" {
		scope, dev = "device", sql.NullString{String: deviceID, Valid: true}
	}
	_, err := tx.ExecContext(ctx, "INSERT INTO change_log (scope, device_id, kind, created_at) VALUES (?, ?, ?, NOW(6))", scope, dev, kind)
	return err
}
