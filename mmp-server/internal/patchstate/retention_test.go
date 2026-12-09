// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package patchstate_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"mmp/server/internal/db"
	"mmp/server/internal/patchstate"
	"mmp/server/internal/testdb"
)

const dayS = 86400

type rfx struct {
	t   *testing.T
	d   *sql.DB
	now time.Time
	dsn string
}

// newRfx opens the test database with the privileged account (fixtures; under MMP_TEST_GRANTS=1 testdb.New's handle is
// the run-time account).
func newRfx(t *testing.T) *rfx {
	t.Helper()
	_, dsn := testdb.New(t)
	schema := dsn[strings.LastIndex(dsn, "/")+1:]
	base := strings.TrimSuffix(os.Getenv("MMP_TEST_DSN"), "/") + "/"
	p, err := db.Open(base + schema)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	return &rfx{t: t, d: p, dsn: base + schema, now: time.Now()}
}

func (f *rfx) ago(days int) int64 { return f.now.Unix() - int64(days)*dayS }

func (f *rfx) exec(q string, a ...any) {
	f.t.Helper()
	if _, err := f.d.Exec(q, a...); err != nil {
		f.t.Fatal(err)
	}
}

func (f *rfx) count(table string) int {
	var n int
	if err := f.d.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

func (f *rfx) ids(q string) string {
	rows, err := f.d.Query(q)
	if err != nil {
		f.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		rows.Scan(&s)
		out = append(out, s)
	}
	return strings.Join(out, ",")
}

// daily adds a patch_daily row for the UTC day days ago.
func (f *rfx) daily(dev string, days int) {
	at := f.ago(days)
	f.exec(`INSERT INTO patch_daily (day, device_id, kind, n_other, n_total, exact, scanned_at) VALUES (?, ?, 'pkg', 1, 1, 1, ?)`,
		time.Unix(at, 0).UTC().Format(time.DateOnly), dev, at)
}

func (f *rfx) hist(dev, to string, days int) {
	f.exec("INSERT INTO device_os_history (device_id, at, old_version, new_version) VALUES (?, ?, 'x', ?)", dev, f.ago(days), to)
}

// kb adds a device_kbs row; removed < 0: listed now. job: its installed_job.
func (f *rfx) kb(dev, kb string, removedDays int, job string) {
	var rm, j any
	if removedDays >= 0 {
		rm = f.ago(removedDays)
	}
	if job != "" {
		j = job
	}
	f.exec(`INSERT INTO device_kbs (device_id, kb, first_seen_at, last_seen_at, removed_at, baseline, installed_job) VALUES (?, ?, ?, ?, ?, 0, ?)`,
		dev, kb, f.ago(900), f.ago(900), rm, j)
}

func (f *rfx) inst(dev, kb, job string, days int) {
	f.exec("INSERT INTO kb_installs (device_id, kb, job_id, finished_at) VALUES (?, ?, ?, ?)", dev, kb, job, f.ago(days))
}

// fol adds a scan_followups row closed days ago (days < 0: open).
func (f *rfx) fol(trigger, state string, days int) {
	if days < 0 {
		f.exec("INSERT INTO scan_followups (trigger_job, device_id, action, kind, trigger_at, created_at, state) VALUES (?, 'd1', 'wua.install', 'wua', 1, ?, ?)",
			trigger, f.now.UTC().AddDate(0, 0, -400), state)
		return
	}
	f.exec(`INSERT INTO scan_followups (trigger_job, device_id, action, kind, trigger_at, created_at, state, closed_at)
		VALUES (?, 'd1', 'wua.install', 'wua', 1, ?, ?, ?)`, trigger, f.now.UTC().AddDate(0, 0, -400), state, f.now.UTC().AddDate(0, 0, -days))
}

// The option: default 180 days, range 30 days..10 years, audited with old and new value; independent of the scan age.
func TestPatchRetentionOption(t *testing.T) {
	f := newRfx(t)
	ctx := context.Background()
	if v, err := patchstate.Retention(ctx, f.d); err != nil || v != 180*dayS || patchstate.DefaultRetention != 180*dayS {
		t.Fatalf("default %d %v", v, err)
	}
	for _, bad := range []int64{0, -1, 30*dayS - 1, 3650*dayS + 1} {
		if err := patchstate.SetRetention(ctx, f.d, "user:t", bad); !errors.Is(err, patchstate.ErrRetentionRange) {
			t.Errorf("%d accepted: %v", bad, err)
		}
	}
	if f.count("audit_log") != 0 {
		t.Fatal("a refused value was audited")
	}
	for _, ok := range []int64{30 * dayS, 3650 * dayS, 90 * dayS} {
		if err := patchstate.SetRetention(ctx, f.d, "user:t", ok); err != nil {
			t.Fatalf("%d: %v", ok, err)
		}
		if v, _ := patchstate.Retention(ctx, f.d); v != ok {
			t.Fatalf("stored %d, read %d", ok, v)
		}
	}
	rows, err := f.d.Query("SELECT actor, object_ref, data FROM audit_log WHERE action = 'option.set' ORDER BY seq")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []map[string]int64
	for rows.Next() {
		var actor, target, detail string
		rows.Scan(&actor, &target, &detail)
		var m map[string]int64
		if actor != "user:t" || target != patchstate.OptRetention || json.Unmarshal([]byte(detail), &m) != nil {
			t.Fatalf("audit row %q %q %q", actor, target, detail)
		}
		got = append(got, m)
	}
	if len(got) != 3 || got[0]["old"] != 180*dayS || got[0]["value"] != 30*dayS || got[1]["old"] != 30*dayS || got[2]["old"] != 3650*dayS || got[2]["value"] != 90*dayS {
		t.Errorf("audit values %v", got)
	}
	f.exec("UPDATE server_options SET value = '5' WHERE name = ?", patchstate.OptRetention)
	if v, _ := patchstate.Retention(ctx, f.d); v != 180*dayS {
		t.Errorf("out-of-range stored value reads %d", v)
	}
	if v, _ := patchstate.Option(ctx, f.d); v != patchstate.DefaultScanMaxAge {
		t.Errorf("the scan age changed: %d", v)
	}
}

// One rule per table: old rows go, recent ones stay, the current state stays, references stay valid.
func TestPatchPrune(t *testing.T) {
	f := newRfx(t)
	ctx := context.Background()

	// Current state, however old.
	f.exec(`INSERT INTO device_scan (device_id, kind, scanned_at, n_total) VALUES ('d1', 'pkg', ?, 3)`, f.ago(900))
	f.exec(`INSERT INTO device_missing (device_id, ord, kind, name) VALUES ('d1', 0, 'pkg', 'bash')`)
	f.exec(`INSERT INTO device_os (device_id, inventory_seq, collected_at) VALUES ('d1', 1, ?)`, f.ago(900))

	// patch_daily: the day of the cut (180 days ago) stays, the day before goes.
	f.daily("d1", 400)
	f.daily("d1", 181)
	f.daily("d1", 180)
	f.daily("d1", 14)
	f.daily("d2", 1)

	// device_os_history: the newest row of a device stays however old; d2's recent rows stay.
	f.hist("d1", "a", 700)
	f.hist("d1", "b", 500) // newest of d1, old: kept
	f.hist("d3", "a", 300)
	f.hist("d3", "b", 300) // same time: the later id is the newest
	f.hist("d2", "a", 200)
	f.hist("d2", "b", 10)

	// device_kbs: listed now (old) stays; removed long ago goes; removed recently stays.
	f.kb("d1", "KB1", -1, "jcur")   // listed, its install is 400 days old: kept with its record
	f.kb("d1", "KB2", 500, "jgone") // removed long ago: row goes, so its record is free
	f.kb("d1", "KB3", 10, "jrec")   // removed recently, install old: row and record stay
	f.kb("d1", "KB4", -1, "")       // listed, no install record
	f.kb("d1", "KB5", 181, "")      // removed just before the cut: goes
	// kb_installs
	f.inst("d1", "KB1", "jcur", 400)
	f.inst("d1", "KB1", "jold", 450) // an older install of the same KB, not the linked one: goes
	f.inst("d1", "KB2", "jgone", 500)
	f.inst("d1", "KB3", "jrec", 300)
	f.inst("d1", "KB6", "jnew", 5) // recent, no device_kbs row yet: stays

	// scan_followups: closed old goes (every closed state), closed recent stays, open stays however old.
	f.fol("t1", "created", 300)
	f.fol("t2", "covered", 181)
	f.fol("t3", "skipped", 179)
	f.fol("t4", "open", -1)
	f.fol("t5", "created", 1)

	p, err := patchstate.Prune(ctx, f.d, f.now, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if p.Daily != 2 || p.OSChanges != 3 || p.KBs != 2 || p.Installs != 2 || p.FollowUps != 2 || p.Total() != 11 {
		t.Errorf("pruned %s", p)
	}
	if got := f.ids("SELECT CONCAT(device_id, '-', DATEDIFF(UTC_DATE(), day)) FROM patch_daily ORDER BY device_id, day"); got != "d1-180,d1-14,d2-1" {
		t.Errorf("daily left: %s", got)
	}
	if got := f.ids("SELECT CONCAT(device_id, '-', new_version) FROM device_os_history ORDER BY device_id, new_version"); got != "d1-b,d2-b,d3-b" {
		t.Errorf("os history left: %s", got)
	}
	if got := f.ids("SELECT kb FROM device_kbs ORDER BY kb"); got != "KB1,KB3,KB4" {
		t.Errorf("kbs left: %s", got)
	}
	if got := f.ids("SELECT job_id FROM kb_installs ORDER BY job_id"); got != "jcur,jnew,jrec" {
		t.Errorf("installs left: %s", got)
	}
	// Every kept installed_job still has its record.
	if got := f.ids(`SELECT k.kb FROM device_kbs k WHERE k.installed_job IS NOT NULL AND NOT EXISTS
		(SELECT 1 FROM kb_installs i WHERE i.device_id = k.device_id AND i.kb = k.kb AND i.job_id = k.installed_job)`); got != "" {
		t.Errorf("dangling installed_job: %s", got)
	}
	if got := f.ids("SELECT trigger_job FROM scan_followups ORDER BY trigger_job"); got != "t3,t4,t5" {
		t.Errorf("follow-ups left: %s", got)
	}
	if f.count("device_scan") != 1 || f.count("device_missing") != 1 || f.count("device_os") != 1 {
		t.Error("current state was pruned")
	}
	// Idempotent; a longer option keeps more; a shorter one removes more but never below 30 days.
	if p, _ := patchstate.Prune(ctx, f.d, f.now, 1000); p.Total() != 0 {
		t.Errorf("second run %s", p)
	}
	if err := patchstate.SetRetention(ctx, f.d, "user:t", 30*dayS); err != nil {
		t.Fatal(err)
	}
	p, _ = patchstate.Prune(ctx, f.d, f.now, 1000)
	if p.Daily != 1 || p.OSChanges != 0 || p.KBs != 0 || p.Installs != 0 || p.FollowUps != 1 { // the day 180 row and t3 go; every history row left is newest or recent
		t.Errorf("30 days: %s", p)
	}
	if got := f.ids("SELECT new_version FROM device_os_history WHERE device_id = 'd2'"); got != "b" {
		t.Errorf("d2 history after 30 days: %s", got)
	}
	if got := f.ids("SELECT kb FROM device_kbs ORDER BY kb"); got != "KB1,KB3,KB4" {
		t.Errorf("kbs after 30 days: %s", got)
	}
	if err := patchstate.SetRetention(ctx, f.d, "user:t", 3650*dayS); err != nil {
		t.Fatal(err)
	}
	if p, _ := patchstate.Prune(ctx, f.d, f.now, 1000); p.Total() != 0 {
		t.Errorf("ten years: %s", p)
	}
}

// At most limit rows of each kind per call; calling again continues.
func TestPatchPruneBatch(t *testing.T) {
	f := newRfx(t)
	ctx := context.Background()
	for i := 0; i < 25; i++ {
		n := string(rune('a' + i))
		f.daily("d"+n, 300)
		f.hist("d1", n, 300+i)
		f.kb("d1", "KB"+n, 300, "")
		f.inst("d9", "KB"+n, "j"+n, 300)
		f.fol("t"+n, "created", 300)
	}
	f.hist("d1", "newest", 299) // the newest of d1 (and 24 older rows to prune)
	f.daily("d1", 1)
	calls := 0
	for {
		p, err := patchstate.Prune(ctx, f.d, f.now, 10)
		if err != nil {
			t.Fatal(err)
		}
		calls++
		if calls == 1 && (p.Daily != 10 || p.OSChanges != 10 || p.KBs != 10 || p.Installs != 10 || p.FollowUps != 10) {
			t.Errorf("first call %s", p)
		}
		if !p.Full(10) {
			break
		}
		if calls > 10 {
			t.Fatal("does not finish")
		}
	}
	if calls != 3 || f.count("patch_daily") != 1 || f.count("device_os_history") != 1 || f.count("device_kbs") != 0 ||
		f.count("kb_installs") != 0 || f.count("scan_followups") != 0 {
		t.Errorf("calls %d, left %d/%d/%d/%d/%d", calls, f.count("patch_daily"), f.count("device_os_history"), f.count("device_kbs"),
			f.count("kb_installs"), f.count("scan_followups"))
	}
	if p, err := patchstate.Prune(ctx, f.d, f.now, 0); err != nil || p.Total() != 0 {
		t.Errorf("limit 0: %s %v", p, err)
	}
}

// With the real accounts: the retention account prunes (it reads the option from the database) and can write nothing
// else; the run-time account can neither prune nor delete.
func TestPatchPruneAccounts(t *testing.T) {
	f := newRfx(t)
	ctx := context.Background()
	app, ret, _ := testdb.Accounts(t, f.dsn)
	open := func(s string) *sql.DB {
		d, err := db.Open(s)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { d.Close() })
		return d
	}
	ad, rd := open(app), open(ret)
	f.exec(`INSERT INTO device_scan (device_id, kind, scanned_at, n_total) VALUES ('d1', 'pkg', ?, 3)`, f.ago(900))
	f.daily("d1", 300)
	f.daily("d1", 1)
	f.hist("d1", "a", 300)
	f.hist("d1", "b", 290)
	f.kb("d1", "KB1", 300, "j1")
	f.kb("d1", "KB2", -1, "")
	f.inst("d1", "KB1", "j1", 300)
	f.fol("t1", "created", 300)
	if _, err := patchstate.Prune(ctx, ad, f.now, 100); err == nil {
		t.Error("the run-time account pruned")
	}
	if f.count("patch_daily") != 2 || f.count("device_os_history") != 2 || f.count("device_kbs") != 2 || f.count("kb_installs") != 1 || f.count("scan_followups") != 1 {
		t.Fatal("the run-time account removed rows")
	}
	if err := patchstate.SetRetention(ctx, ad, "user:t", 60*dayS); err != nil {
		t.Fatalf("the run-time account sets the option: %v", err)
	}
	p, err := patchstate.Prune(ctx, rd, f.now, 100)
	if err != nil {
		t.Fatalf("retention account: %v", err)
	}
	if p.Daily != 1 || p.OSChanges != 1 || p.KBs != 1 || p.Installs != 1 || p.FollowUps != 1 {
		t.Errorf("pruned %s", p)
	}
	if f.count("device_scan") != 1 || f.count("device_kbs") != 1 {
		t.Error("the current state was pruned")
	}
	for _, q := range []string{"DELETE FROM device_scan", "DELETE FROM device_missing", "DELETE FROM device_os", "DELETE FROM server_options",
		"UPDATE device_kbs SET removed_at = NULL", "UPDATE scan_followups SET state = 'open'", "UPDATE patch_daily SET n_total = 0",
		"INSERT INTO kb_installs (device_id, kb, job_id, finished_at) VALUES ('d', 'KB1', 'j', 1)", "DELETE FROM audit_log"} {
		if _, err := rd.Exec(q); err == nil {
			t.Errorf("retention account ran %s", q)
		}
	}
	for _, q := range []string{"DELETE FROM patch_daily", "DELETE FROM device_os_history", "DELETE FROM device_kbs", "DELETE FROM kb_installs", "DELETE FROM scan_followups"} {
		if _, err := ad.Exec(q); err == nil {
			t.Errorf("run-time account ran %s", q)
		}
	}
}
