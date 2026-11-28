// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package testdb gives tests a fresh, migrated MariaDB database. Tests that need one are skipped unless
// MMP_TEST_DSN names a server and an account that may create databases, e.g.
// MMP_TEST_DSN='mmp:secret@tcp(127.0.0.1:3306)/'.
package testdb

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"mmp/server/internal/db"
)

// New creates database mmp_t_<n>, applies the migrations and drops it when the test ends.
func New(t testing.TB) (*sql.DB, string) {
	t.Helper()
	base := os.Getenv("MMP_TEST_DSN")
	if base == "" {
		t.Skip("MMP_TEST_DSN not set; skipping the MariaDB test")
	}
	base = strings.TrimSuffix(base, "/") + "/"
	admin, err := sql.Open("mysql", base)
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("mmp_t_%d", time.Now().UnixNano())
	if _, err := admin.Exec("CREATE DATABASE " + name + " CHARACTER SET utf8mb4 COLLATE utf8mb4_bin"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		admin.Exec("DROP DATABASE " + name)
		admin.Close()
	})
	if err := db.Migrate(context.Background(), base+name); err != nil {
		t.Fatal(err)
	}
	dsn := base + name
	if os.Getenv("MMP_TEST_GRANTS") == "1" {
		// N154 check: the code under test runs with the run-time account's grants (fixtures that write directly
		// may fail too; the slice-12 build notes).
		dsn, _, _ = Accounts(t, dsn)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d, dsn
}

// Accounts creates the three least-privilege accounts of N154 (run time, retention, migration) for the database
// behind dsn (from New), applies db.GrantsSQL with the base account and drops them when the test ends. It returns
// their DSNs. The base account needs CREATE USER and GRANT OPTION; without them the test is skipped.
func Accounts(t testing.TB, dsn string) (app, retention, migrate string) {
	t.Helper()
	base := os.Getenv("MMP_TEST_DSN")
	base = strings.TrimSuffix(base, "/") + "/"
	schema := strings.TrimPrefix(dsn, base)
	admin, err := sql.Open("mysql", base+schema)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close() })
	host := "%"
	n := time.Now().UnixNano() % 1e9
	names := [3]string{fmt.Sprintf("mmpa%d", n), fmt.Sprintf("mmpr%d", n), fmt.Sprintf("mmpm%d", n)}
	pw := fmt.Sprintf("t-%d-pw", time.Now().UnixNano()) // test only
	for _, u := range names {
		if _, err := admin.Exec("CREATE USER '" + u + "'@'" + host + "' IDENTIFIED BY '" + pw + "'"); err != nil {
			t.Skipf("MMP_TEST_DSN can't create accounts: %v", err)
		}
		u := u
		t.Cleanup(func() { admin.Exec("DROP USER '" + u + "'@'" + host + "'") })
	}
	script, err := db.GrantsSQL(schema, names[0]+"@"+host, names[1]+"@"+host, names[2]+"@"+host)
	if err != nil {
		t.Fatal(err)
	}
	for _, st := range db.SplitScript(script) {
		if _, err := admin.Exec(st); err != nil {
			t.Fatalf("%s: %v", st, err)
		}
	}
	at := strings.TrimPrefix(base, strings.SplitN(base, "@", 2)[0]) // "@tcp(host:port)/"
	mk := func(u string) string { return u + ":" + pw + at + schema }
	return mk(names[0]), mk(names[1]), mk(names[2])
}
