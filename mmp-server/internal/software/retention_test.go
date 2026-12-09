// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package software_test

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
	"mmp/server/internal/software"
	"mmp/server/internal/testdb"
)

const day = 86400

// priv opens the test database with the privileged test account (fixtures; under MMP_TEST_GRANTS=1 the handle of
// testdb.New is the run-time account).
func priv(t *testing.T) (*sql.DB, string) {
	t.Helper()
	d, dsn := testdb.New(t)
	schema := dsn[strings.LastIndex(dsn, "/")+1:]
	base := strings.TrimSuffix(os.Getenv("MMP_TEST_DSN"), "/") + "/"
	p, err := db.Open(base + schema)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	_ = d
	return p, base + schema
}

type fx struct {
	t   *testing.T
	d   *sql.DB
	now time.Time
	dsn string // the privileged DSN of the schema
}

func (f *fx) ago(days int) int64 { return f.now.Unix() - int64(days)*day }

func (f *fx) exec(q string, a ...any) {
	f.t.Helper()
	if _, err := f.d.Exec(q, a...); err != nil {
		f.t.Fatal(err)
	}
}

// ver adds a device_software row; removed < 0: installed now, else removed that many days ago.
func (f *fx) ver(dev, name, version string, firstDays, removedDays int) {
	var rm any
	if removedDays >= 0 {
		rm = f.ago(removedDays)
	}
	f.exec(`INSERT INTO device_software (device_id, kind, name, arch, version, first_seen_at, version_since, removed_at, baseline)
		VALUES (?, 'pkg', ?, 'amd64', ?, ?, ?, ?, 0)`, dev, name, version, f.ago(firstDays), f.ago(firstDays), rm)
}

// chg adds a change seen seenDays ago whose previous inventory was prevDays ago.
func (f *fx) chg(dev, name string, seenDays, prevDays int) {
	f.exec(`INSERT INTO software_changes (device_id, kind, name, arch, change_kind, from_version, to_version, seen_at, prev_seen_at, inventory_seq)
		VALUES (?, 'pkg', ?, 'amd64', 'upgraded', '1', '2', ?, ?, 2)`, dev, name, f.ago(seenDays), f.ago(prevDays))
}

func (f *fx) job(id, dev string, daysAgo int) {
	f.exec("INSERT INTO software_jobs (job_id, device_id, kind, action, finished_at) VALUES (?, ?, 'pkg', 'pkg.upgrade', ?)", id, dev, f.ago(daysAgo))
}

func (f *fx) state(dev string, daysAgo int) {
	f.exec("INSERT INTO device_software_state (device_id, kind, inventory_seq, seen_at, baseline_at, truncated, items) VALUES (?, 'pkg', 9, ?, ?, 0, 1)",
		dev, f.ago(daysAgo), f.ago(400))
}

func (f *fx) count(table string) int {
	var n int
	if err := f.d.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

func (f *fx) ids(q string) string {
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

func newFx(t *testing.T) *fx {
	d, dsn := priv(t)
	return &fx{t: t, d: d, dsn: dsn, now: time.Now()}
}

// The option: default 180 days, range 30 days..10 years, stored with an audit row of the old and new value.
func TestRetentionOption(t *testing.T) {
	f := newFx(t)
	ctx := context.Background()
	if v, err := software.Retention(ctx, f.d); err != nil || v != 180*day || software.DefaultRetention != 180*day {
		t.Fatalf("default %d %v", v, err)
	}
	for _, bad := range []int64{0, -1, 30*day - 1, 3650*day + 1} {
		if err := software.SetRetention(ctx, f.d, "user:t", bad); !errors.Is(err, software.ErrRetentionRange) {
			t.Errorf("%d accepted: %v", bad, err)
		}
	}
	if f.count("audit_log") != 0 {
		t.Fatal("a refused value was audited")
	}
	for _, ok := range []int64{30 * day, 3650 * day, 90 * day} {
		if err := software.SetRetention(ctx, f.d, "user:t", ok); err != nil {
			t.Fatalf("%d: %v", ok, err)
		}
		if v, _ := software.Retention(ctx, f.d); v != ok {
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
		if actor != "user:t" || target != software.OptRetention || json.Unmarshal([]byte(detail), &m) != nil {
			t.Fatalf("audit row %q %q %q", actor, target, detail)
		}
		got = append(got, m)
	}
	if len(got) != 3 || got[0]["old"] != 180*day || got[0]["value"] != 30*day || got[1]["old"] != 30*day || got[2]["old"] != 3650*day || got[2]["value"] != 90*day {
		t.Errorf("audit values %v", got)
	}
	// A stored value out of range (never written by SetRetention) reads as the default.
	f.exec("UPDATE server_options SET value = '5' WHERE name = ?", software.OptRetention)
	if v, _ := software.Retention(ctx, f.d); v != 180*day {
		t.Errorf("out-of-range stored value reads %d", v)
	}
}

// Old changes and no-longer-installed versions go; recent ones stay; installed versions stay however old; the
// device's state stays.
func TestPrune(t *testing.T) {
	f := newFx(t)
	ctx := context.Background()
	f.chg("d1", "old1", 200, 201)
	f.chg("d1", "old2", 181, 190)
	f.chg("d1", "new1", 179, 190)
	f.chg("d1", "new2", 1, 2)
	f.ver("d1", "cur", "3", 1000, -1)    // installed, first seen long ago
	f.ver("d1", "cur", "2", 1000, 500)   // replaced long ago: pruned
	f.ver("d1", "cur", "1", 1000, 181)   // replaced just before the cut: pruned
	f.ver("d1", "recent", "1", 300, 179) // removed recently: kept
	f.ver("d1", "gone", "1", 900, 900)   // removed long ago: pruned
	f.ver("d1", "base", "1", 2000, -1)   // never touched
	f.state("d1", 1)
	p, err := software.Prune(ctx, f.d, f.now, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if p.Changes != 2 || p.Versions != 3 || p.Total() != 5 {
		t.Errorf("pruned %s", p)
	}
	if got := f.ids("SELECT name FROM software_changes ORDER BY name"); got != "new1,new2" {
		t.Errorf("changes left: %s", got)
	}
	if got := f.ids("SELECT CONCAT(name, '-', version) FROM device_software ORDER BY name, version"); got != "base-1,cur-3,recent-1" {
		t.Errorf("versions left: %s", got)
	}
	var first int64
	f.d.QueryRow("SELECT first_seen_at FROM device_software WHERE name = 'cur'").Scan(&first)
	if first != f.ago(1000) || f.count("device_software_state") != 1 {
		t.Errorf("first_seen %d, states %d", first, f.count("device_software_state"))
	}
	// Idempotent; and a longer option keeps more.
	if p, _ := software.Prune(ctx, f.d, f.now, 1000); p.Total() != 0 {
		t.Errorf("second run %s", p)
	}
	if err := software.SetRetention(ctx, f.d, "user:t", 3650*day); err != nil {
		t.Fatal(err)
	}
	if p, _ := software.Prune(ctx, f.d, f.now, 1000); p.Total() != 0 {
		t.Errorf("ten years: %s", p)
	}
	if err := software.SetRetention(ctx, f.d, "user:t", 30*day); err != nil {
		t.Fatal(err)
	}
	p, _ = software.Prune(ctx, f.d, f.now, 1000)
	if p.Changes != 1 || p.Versions != 1 { // new1 (179 days), recent-1 (179 days)
		t.Errorf("30 days: %s", p)
	}
	if got := f.ids("SELECT CONCAT(name, '-', version) FROM device_software ORDER BY name"); got != "base-1,cur-3" {
		t.Errorf("versions left after 30 days: %s", got)
	}
}

// A job that explains a retained change stays however old; others go; so does a job after the device's newest
// processed inventory (the next change's window); one in a pruned change's window goes with it.
func TestPruneJobs(t *testing.T) {
	f := newFx(t)
	ctx := context.Background()
	// d1: a change seen 100 days ago, its previous inventory 250 days ago (a long gap): a job 200 days ago explains it.
	f.chg("d1", "bash", 100, 250)
	f.job("explains", "d1", 200)
	f.job("outside", "d1", 260) // before the window
	f.job("recent", "d1", 10)   // newer than the cut
	f.state("d1", 1)
	// d2: a change seen 190 days ago (pruned), its job goes with it.
	f.chg("d2", "bash", 190, 195)
	f.job("pruned-window", "d2", 192)
	f.state("d2", 1)
	// d3: silent for 300 days: a job 250 days ago is after its newest processed inventory, so it stays.
	f.job("pending", "d3", 250)
	f.job("before-state", "d3", 320)
	f.state("d3", 300)
	// d4: no state row at all: age only.
	f.job("nostate", "d4", 220)
	// A change of another kind or device doesn't protect the job.
	f.chg("d5", "bash", 100, 250)
	f.job("other-device", "d6", 200)
	f.state("d6", 1)
	p, err := software.Prune(ctx, f.d, f.now, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.ids("SELECT job_id FROM software_jobs ORDER BY job_id"); got != "explains,pending,recent" {
		t.Errorf("jobs left: %s (pruned %s)", got, p)
	}
	// The retained change still shows its likely job through the read path.
	chs, err := software.History(ctx, f.d, "d1", 10, 0)
	if err != nil || len(chs) != 1 || chs[0].LikelyJob != "explains" {
		t.Errorf("likely job after the prune: %+v %v", chs, err)
	}
}

// At most limit rows of each kind per call; calling again continues.
func TestPruneBatch(t *testing.T) {
	f := newFx(t)
	ctx := context.Background()
	for i := 0; i < 25; i++ {
		f.chg("d1", "n"+string(rune('a'+i)), 300, 301)
		f.ver("d1", "v"+string(rune('a'+i)), "1", 400, 300)
		f.job("j"+string(rune('a'+i)), "d9", 300)
	}
	f.chg("d1", "keep", 1, 2)
	f.state("d1", 1)
	calls := 0
	for {
		p, err := software.Prune(ctx, f.d, f.now, 10)
		if err != nil {
			t.Fatal(err)
		}
		calls++
		if calls == 1 && (p.Changes != 10 || p.Versions != 10 || p.Jobs != 10) {
			t.Errorf("first call %s", p)
		}
		if p.Changes < 10 && p.Versions < 10 && p.Jobs < 10 {
			break
		}
		if calls > 10 {
			t.Fatal("does not finish")
		}
	}
	if calls != 3 || f.count("software_changes") != 1 || f.count("device_software") != 0 || f.count("software_jobs") != 0 {
		t.Errorf("calls %d, left %d/%d/%d", calls, f.count("software_changes"), f.count("device_software"), f.count("software_jobs"))
	}
	if p, err := software.Prune(ctx, f.d, f.now, 0); err != nil || p.Total() != 0 {
		t.Errorf("limit 0: %s %v", p, err)
	}
}

// With the real accounts: the retention account prunes (it reads the option from the database); the run-time
// account can neither prune nor delete.
func TestPruneAccounts(t *testing.T) {
	f := newFx(t)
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
	f.chg("d1", "old", 300, 301)
	f.chg("d1", "new", 1, 2)
	f.ver("d1", "gone", "1", 400, 300)
	f.ver("d1", "cur", "1", 400, -1)
	f.job("oldjob", "d1", 300)
	f.state("d1", 1)
	if _, err := software.Prune(ctx, ad, f.now, 100); err == nil {
		t.Error("the run-time account pruned")
	}
	if f.count("software_changes") != 2 || f.count("device_software") != 2 || f.count("software_jobs") != 1 {
		t.Fatal("the run-time account removed rows")
	}
	if err := software.SetRetention(ctx, ad, "user:t", 60*day); err != nil {
		t.Fatalf("the run-time account sets the option: %v", err)
	}
	p, err := software.Prune(ctx, rd, f.now, 100)
	if err != nil {
		t.Fatalf("retention account: %v", err)
	}
	if p.Changes != 1 || p.Versions != 1 || p.Jobs != 1 {
		t.Errorf("pruned %s", p)
	}
	if got := f.ids("SELECT name FROM device_software"); got != "cur" || f.count("device_software_state") != 1 {
		t.Errorf("left %q", got)
	}
	// The retention account can't write anything else.
	for _, q := range []string{"DELETE FROM device_software_state", "UPDATE device_software SET removed_at = NULL",
		"INSERT INTO software_jobs (job_id, device_id, kind, action, finished_at) VALUES ('x', 'd', 'pkg', 'a', 1)",
		"DELETE FROM server_options", "UPDATE software_changes SET seen_at = 0"} {
		if _, err := rd.Exec(q); err == nil {
			t.Errorf("retention account ran %s", q)
		}
	}
	for _, q := range []string{"DELETE FROM software_changes", "DELETE FROM device_software", "DELETE FROM software_jobs"} {
		if _, err := ad.Exec(q); err == nil {
			t.Errorf("run-time account ran %s", q)
		}
	}
}
