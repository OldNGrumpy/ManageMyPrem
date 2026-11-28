// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package db_test

import (
	"context"
	"testing"

	"mmp/server/internal/db"
	"mmp/server/internal/testdb"
)

// The normal pool refuses stacked statements (no multiStatements); migrations ran on their own connection.
func TestPoolRefusesStackedStatements(t *testing.T) {
	_, dsn := testdb.New(t)
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx := context.Background()
	if _, err := d.ExecContext(ctx, "SELECT 1; SELECT 2"); err == nil {
		t.Fatal("Exec accepted stacked statements")
	}
	if rows, err := d.QueryContext(ctx, "SELECT 1; SELECT 2"); err == nil {
		rows.Close()
		t.Fatal("Query accepted stacked statements")
	}
	if err := db.CheckVersion(ctx, d); err != nil {
		t.Fatalf("migrations not applied: %v", err)
	}
	var one int
	if err := d.QueryRowContext(ctx, "SELECT ?", 1).Scan(&one); err != nil || one != 1 {
		t.Fatal("single statement with a parameter", err)
	}
}
