// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package db_test

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"mmp/server/internal/audit"
	"mmp/server/internal/db"
	"mmp/server/internal/testdb"
)

// Every table of the schema has a run-time entry, and every granted column exists (N154): a migration that adds a
// table or a changing column must update db.RunTime.
func TestGrantsCoverSchema(t *testing.T) {
	d, dsn := testdb.New(t)
	schema := dsn[strings.LastIndex(dsn, "/")+1:]
	ctx := context.Background()
	cols := map[string]map[string]bool{}
	rows, err := d.QueryContext(ctx, "SELECT table_name, column_name FROM information_schema.columns WHERE table_schema = ?", schema)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var tb, c string
		rows.Scan(&tb, &c)
		if cols[tb] == nil {
			cols[tb] = map[string]bool{}
		}
		cols[tb][c] = true
	}
	rows.Close()
	listed := map[string]bool{}
	check := func(gs []db.TableGrant) {
		for _, g := range gs {
			if cols[g.Table] == nil {
				t.Errorf("grant for unknown table %s", g.Table)
			}
			for _, c := range g.Update {
				if !cols[g.Table][c] {
					t.Errorf("grant UPDATE on unknown column %s.%s", g.Table, c)
				}
			}
		}
	}
	check(db.RunTime)
	check(db.Retention)
	for _, g := range db.RunTime {
		if listed[g.Table] {
			t.Errorf("table %s listed twice", g.Table)
		}
		listed[g.Table] = true
	}
	for tb := range cols {
		if !listed[tb] {
			t.Errorf("table %s has no run-time grant entry (db.RunTime)", tb)
		}
	}
	if _, err := db.GrantsSQL("x;y", "a@localhost", "", ""); err == nil {
		t.Error("bad schema name accepted")
	}
	if _, err := db.GrantsSQL("mmp", "a'b@localhost", "", ""); err == nil {
		t.Error("bad account accepted")
	}
}

func mustFail(t *testing.T, d *sql.DB, what, q string, args ...any) {
	t.Helper()
	if _, err := d.Exec(q, args...); err == nil {
		t.Errorf("%s: %s succeeded", what, q)
	}
}

func mustWork(t *testing.T, d *sql.DB, what, q string, args ...any) {
	t.Helper()
	if _, err := d.Exec(q, args...); err != nil {
		t.Errorf("%s: %s: %v", what, q, err)
	}
}

// Forbidden writes fail (N154): the run-time account can't change or remove audit rows or job results, change a
// job's signed columns, delete jobs or logs, or run DDL; the retention account can only prune logs; and the
// triggers stop UPDATE/DELETE on audit_log and job_results even for the migration account.
func TestForbiddenWrites(t *testing.T) {
	full, dsn := testdb.New(t)
	appDSN, retDSN, migDSN := testdb.Accounts(t, dsn)
	ctx := context.Background()
	open := func(s string) *sql.DB {
		d, err := db.Open(s)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { d.Close() })
		return d
	}
	app, ret, mig := open(appDSN), open(retDSN), open(migDSN)

	// Fixtures with the full account: one audit row, one job, one result, one log batch.
	if err := db.Tx(ctx, full, func(tx *sql.Tx) error { return audit.Append(ctx, tx, "test", "test.fixture", "x", nil) }); err != nil {
		t.Fatal(err)
	}
	mustWork(t, full, "fixture", `INSERT INTO jobs (job_id, device_id, task_digest, params, mode, not_before, not_after, timeout_s, state,
		digest, envelope, origin, origin_ref, created_by, created_at) VALUES ('j1', 'd1', 'sha256:x', '{}', 'none', 1, 2, 60, 'ready',
		'sha256:y', 'e', 'user', 'r1', 'test', NOW(6))`)
	mustWork(t, full, "fixture", `INSERT INTO job_results (job_id, run_id, state, device_id, received_at, envelope) VALUES
		('j1', 'r1', 'finished', 'd1', NOW(6), 'e')`)

	// Run time: allowed.
	if err := db.Tx(ctx, app, func(tx *sql.Tx) error { return audit.Append(ctx, tx, "test", "test.app", "x", nil) }); err != nil {
		t.Errorf("run time can't append to the audit log: %v", err)
	}
	mustWork(t, app, "run time", "UPDATE jobs SET state = 'cancelled' WHERE job_id = 'j1'")
	mustWork(t, app, "run time", "DELETE FROM sessions WHERE session_id_hash = 'none'")
	var n int
	if err := app.QueryRow("SELECT COUNT(*) FROM audit_log").Scan(&n); err != nil || n != 2 {
		t.Errorf("run time reads audit_log: %d %v", n, err)
	}
	// Run time: forbidden.
	mustFail(t, app, "run time", "UPDATE audit_log SET actor = 'x'")
	mustFail(t, app, "run time", "DELETE FROM audit_log")
	mustFail(t, app, "run time", "UPDATE job_results SET state = 'failed'")
	mustFail(t, app, "run time", "DELETE FROM job_results")
	mustFail(t, app, "run time", "UPDATE jobs SET digest = 'sha256:z' WHERE job_id = 'j1'")
	mustFail(t, app, "run time", "UPDATE jobs SET envelope = 'f' WHERE job_id = 'j1'")
	mustFail(t, app, "run time", "DELETE FROM jobs")
	mustFail(t, app, "run time", "UPDATE trust_objects SET envelope = 'f'")
	mustFail(t, app, "run time", "DELETE FROM trust_objects")
	mustFail(t, app, "run time", "DELETE FROM log_entries")
	mustFail(t, app, "run time", "DELETE FROM approvals")
	mustFail(t, app, "run time", "CREATE TABLE x (a INT)")
	mustFail(t, app, "run time", "DROP TABLE sessions")
	mustFail(t, app, "run time", "ALTER TABLE jobs ADD COLUMN x INT")
	mustFail(t, app, "run time", "DROP TRIGGER audit_log_no_update")
	// Installed software (migration 0026): history is append-only, current rows are never deleted or renamed.
	mustWork(t, app, "run time", `INSERT INTO software_changes (device_id, kind, name, arch, change_kind, seen_at, prev_seen_at, inventory_seq)
		VALUES ('d1', 'pkg', 'bash', 'amd64', 'installed', 2, 1, 2)`)
	mustWork(t, app, "run time", `INSERT INTO device_software (device_id, kind, name, arch, version, first_seen_at, version_since, baseline)
		VALUES ('d1', 'pkg', 'bash', 'amd64', '5.2-1', 1, 1, 1)`)
	mustWork(t, app, "run time", "UPDATE device_software SET removed_at = 2 WHERE device_id = 'd1'")
	mustFail(t, app, "run time", "UPDATE software_changes SET to_version = 'x'")
	mustFail(t, app, "run time", "DELETE FROM software_changes")
	mustFail(t, app, "run time", "UPDATE software_jobs SET finished_at = 0")
	mustFail(t, app, "run time", "DELETE FROM software_jobs")
	mustFail(t, app, "run time", "DELETE FROM device_software")
	mustFail(t, app, "run time", "UPDATE device_software SET version = 'x'")
	mustFail(t, app, "run time", "UPDATE device_software SET first_seen_at = 0")
	mustFail(t, app, "run time", "DELETE FROM device_software_state")

	// Notifications (migration 0027): recipients are disabled, never deleted; outbox rows change state only; the
	// alert's notified_at is the one new column the run-time account may set.
	mustWork(t, app, "run time", `INSERT INTO notify_recipients (address, kinds, created_by, created_at, updated_by, updated_at)
		VALUES ('ops@example.com', '[]', 'test', NOW(6), 'test', NOW(6))`)
	mustWork(t, app, "run time", "UPDATE notify_recipients SET enabled = 0, min_severity = 'high', kinds = '[]', note = 'x', updated_by = 'test', updated_at = NOW(6)")
	// Patch summary (migration 0028): the tick is a column the run-time account may set, the last slot sent too.
	mustWork(t, app, "run time", "UPDATE notify_recipients SET summary = 1, updated_by = 'test', updated_at = NOW(6)")
	mustFail(t, app, "run time", "UPDATE notify_recipients SET address = 'x@example.com'")
	mustFail(t, app, "run time", "UPDATE notify_recipients SET created_by = 'x'")
	mustFail(t, app, "run time", "DELETE FROM notify_recipients")
	mustWork(t, app, "run time", `INSERT INTO notify_outbox (address, kind, subject, body, alert_ids, state, created_at)
		VALUES ('ops@example.com', 'alerts', 's', 'b', '[]', 'queued', NOW(6) - INTERVAL 100 DAY)`)
	mustWork(t, app, "run time", "UPDATE notify_outbox SET state = 'sent', attempts = 1, sent_at = NOW(6), next_attempt_at = NULL, last_error = NULL")
	mustFail(t, app, "run time", "UPDATE notify_outbox SET body = 'x'")
	mustFail(t, app, "run time", "UPDATE notify_outbox SET address = 'x@example.com'")
	mustFail(t, app, "run time", "DELETE FROM notify_outbox")
	mustWork(t, app, "run time", "INSERT INTO notify_state (name, enabled, baseline_alert_id, updated_at) VALUES ('alerts', 0, 0, NOW(6))")
	mustWork(t, app, "run time", "UPDATE notify_state SET enabled = 1, baseline_alert_id = 1, updated_at = NOW(6)")
	mustWork(t, app, "run time", "INSERT INTO notify_state (name, enabled, baseline_alert_id, updated_at) VALUES ('summary', 1, 0, NOW(6))")
	mustWork(t, app, "run time", "UPDATE notify_state SET last_slot = NOW(6), updated_at = NOW(6) WHERE name = 'summary'")
	mustFail(t, app, "run time", "UPDATE notify_state SET name = 'x'")
	mustFail(t, app, "run time", "DELETE FROM notify_state")
	mustWork(t, app, "run time", "UPDATE alerts SET notified_at = NOW(6) WHERE alert_id = 0")
	mustFail(t, app, "run time", "UPDATE alerts SET kind = 'x'")
	mustFail(t, app, "run time", "DELETE FROM alerts")
	mustWork(t, ret, "retention", "DELETE FROM notify_outbox WHERE state IN ('sent', 'failed') AND created_at < NOW(6) - INTERVAL 30 DAY")
	if err := full.QueryRow("SELECT COUNT(*) FROM notify_outbox").Scan(&n); err != nil || n != 0 {
		t.Errorf("retention left %d outbox rows %v", n, err)
	}
	mustFail(t, ret, "retention", "DELETE FROM notify_recipients")
	mustFail(t, ret, "retention", "UPDATE notify_recipients SET summary = 0")
	mustFail(t, ret, "retention", "UPDATE notify_state SET last_slot = NULL")
	mustFail(t, ret, "retention", "UPDATE notify_outbox SET state = 'queued'")
	mustFail(t, ret, "retention", `INSERT INTO notify_outbox (address, kind, subject, body, alert_ids, state, created_at)
		VALUES ('ops@example.com', 'alerts', 's', 'b', '[]', 'queued', NOW(6))`)

	// Retention: logs only.
	mustWork(t, ret, "retention", "DELETE FROM log_entries WHERE device_id = 'none'")
	mustWork(t, ret, "retention", "DELETE FROM log_batches WHERE device_id = 'none'")
	mustWork(t, ret, "retention", "UPDATE devices SET log_retired_seq = 1 WHERE device_id = 'none'")
	mustFail(t, ret, "retention", "INSERT INTO sessions (session_id) VALUES ('x')")
	mustFail(t, ret, "retention", "DELETE FROM jobs")
	// Installed-software history: the retention account deletes it (the rows exist as the run-time account wrote them)
	// and can neither add nor change any.
	mustWork(t, ret, "retention", "DELETE FROM software_changes WHERE seen_at < 0")
	mustWork(t, ret, "retention", "DELETE FROM software_jobs WHERE finished_at < 0")
	mustWork(t, ret, "retention", "DELETE FROM device_software WHERE removed_at IS NOT NULL AND removed_at < 0")
	mustWork(t, ret, "retention", "DELETE FROM device_software WHERE removed_at IS NOT NULL AND removed_at < 3")
	var left int
	if err := full.QueryRow("SELECT COUNT(*) FROM device_software").Scan(&left); err != nil || left != 0 {
		t.Errorf("retention account left %d removed rows %v", left, err)
	}
	mustWork(t, ret, "retention", "SELECT value FROM server_options")
	mustFail(t, ret, "retention", "DELETE FROM device_software_state")
	mustFail(t, ret, "retention", "UPDATE device_software SET removed_at = NULL")
	mustFail(t, ret, "retention", "UPDATE software_changes SET seen_at = 0")
	mustFail(t, ret, "retention", "INSERT INTO software_jobs (job_id, device_id, kind, action, finished_at) VALUES ('x', 'd', 'pkg', 'a', 1)")
	mustFail(t, ret, "retention", "DELETE FROM server_options")
	// Patch-status history: deletable by the retention account only; the current-state tables are not, and nothing is
	// added or changed. The run-time account has no DELETE on any of it.
	for _, tb := range []string{"patch_daily", "device_os_history", "device_kbs", "kb_installs", "scan_followups"} {
		mustWork(t, ret, "retention", "DELETE FROM "+tb+" WHERE 1 = 0")
		mustWork(t, ret, "retention", "SELECT COUNT(*) FROM "+tb)
		mustFail(t, app, "run time", "DELETE FROM "+tb)
	}
	for _, tb := range []string{"device_scan", "device_missing", "device_os"} {
		mustFail(t, ret, "retention", "DELETE FROM "+tb) // current state: never pruned (the run-time account replaces device_missing itself)
	}
	mustFail(t, ret, "retention", "UPDATE device_kbs SET removed_at = NULL")
	mustFail(t, ret, "retention", "UPDATE scan_followups SET state = 'open'")
	mustFail(t, ret, "retention", "INSERT INTO kb_installs (device_id, kb, job_id, finished_at) VALUES ('d', 'KB1', 'j', 1)")
	mustFail(t, ret, "retention", "DELETE FROM audit_log")
	mustFail(t, ret, "retention", "UPDATE devices SET state = 'active'")
	if err := ret.QueryRow("SELECT COUNT(*) FROM audit_log").Scan(&n); err == nil {
		t.Error("retention reads audit_log")
	}

	// Migration: DDL works; the triggers still refuse.
	mustWork(t, mig, "migration", "CREATE TABLE grants_probe (a INT)")
	mustWork(t, mig, "migration", "DROP TABLE grants_probe")
	for _, d := range []*sql.DB{mig, full} {
		mustFail(t, d, "trigger", "UPDATE audit_log SET actor = 'x'")
		mustFail(t, d, "trigger", "DELETE FROM audit_log")
		mustFail(t, d, "trigger", "UPDATE job_results SET state = 'failed'")
		mustFail(t, d, "trigger", "DELETE FROM job_results")
	}
	if err := full.QueryRow("SELECT COUNT(*) FROM job_results").Scan(&n); err != nil || n != 1 {
		t.Errorf("job_results changed: %d %v", n, err)
	}
	// The migrations run with the migration account (fresh schema: nothing to apply, the lock and version work).
	if err := db.Migrate(ctx, migDSN); err != nil {
		t.Errorf("migrate with the migration account: %v", err)
	}
	if err := db.CheckVersion(ctx, app); err != nil {
		t.Errorf("run time reads schema_version: %v", err)
	}
}
