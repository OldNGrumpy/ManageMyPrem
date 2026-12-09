// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package patchstate_test

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/server/internal/fixture"
	"mmp/server/internal/ingest"
	"mmp/server/internal/jobs"
	"mmp/server/internal/patchstate"
)

func builtin(id, action, family, minVer, risk, reboot string) payload.Task {
	return payload.Task{TaskID: id, Version: "1.0.0", Name: action, OS: []payload.TaskOS{{Family: family, MinVersion: minVer}},
		Kind: "builtin", Action: action, Risk: risk, Reboot: reboot, Network: "none", TimeoutS: 3600,
		Output: payload.TaskOutput{Format: "json"}, Params: map[string]payload.ParamSpec{}}
}

var tasks = []payload.Task{
	builtin("lab.wua.scan", "wua.scan", "windows", "10.0", "read-only", "never"),
	builtin("lab.wua.install", "wua.install", "windows", "10.0", "privileged", "may"),
	builtin("lab.pkg.list", "pkg.list_updates", "ubuntu", "22.04", "read-only", "never"),
	builtin("lab.pkg.upgrade", "pkg.upgrade", "ubuntu", "22.04", "privileged", "may"),
}

type env struct {
	t   *testing.T
	f   *fixture.Fixture
	in  *ingest.Ingester
	ctx context.Context
	now int64
	win string
	wk  ed25519.PrivateKey
	lin string
}

// newEnv builds the fixture with the tasks above, or with ts when given (instead of them).
func newEnv(t *testing.T, ts ...payload.Task) *env {
	if len(ts) == 0 {
		ts = tasks
	}
	f := fixture.New(t, ts...)
	e := &env{t: t, f: f, in: &ingest.Ingester{DB: f.DB, InstallationID: f.Installation}, ctx: context.Background(), now: time.Now().Unix(),
		lin: f.DeviceID}
	e.win, e.wk = f.AddDevice(t, "WIN11-HOST", "windows")
	return e
}

func (e *env) key(dev string) ed25519.PrivateKey {
	if dev == e.win {
		return e.wk
	}
	return e.f.ExecutorPriv
}

// result posts one signed RESULT of a new job of task on dev and fails the test unless it is acked. state finished
// or failed; structured nil leaves it out.
func (e *env) result(task, dev, state string, finished int64, structured map[string]any) string {
	e.t.Helper()
	id, digest, err := e.f.Creator.Create(e.ctx, jobs.Request{DeviceID: dev, TaskDigest: e.f.Tasks[task], CreatedBy: "t"})
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.f.DB.Exec("UPDATE jobs SET state = 'delivered' WHERE job_id = ?", id); err != nil {
		e.t.Fatal(err)
	}
	boot := payload.Boot{ID: "b1", Time: 100}
	exit := int64(0)
	r := payload.Result{JobID: id, RunID: ids.NewUUIDv7(), DeviceID: dev, TaskDigest: e.f.Tasks[task], JobDigest: digest, Boot: boot,
		StartedBoot: &boot, State: state, StartedAt: &finished, FinishedAt: &finished}
	if structured != nil {
		r.Structured = structured
	}
	if state == "finished" {
		rb := structured["reboot_required"] == true
		r.ExitCode, r.RebootRequired = &exit, &rb
	}
	resp, err := e.in.Results(e.ctx, dev, []json.RawMessage{e.f.SignAs(e.t, e.key(dev), "RESULT", r)})
	if err != nil || len(resp.Acked) != 1 {
		e.t.Fatalf("result not acked: %v %+v", err, resp)
	}
	return id
}

func (e *env) inventory(dev string, seq int64, sections map[string]any) {
	e.t.Helper()
	env := e.f.SignAs(e.t, e.key(dev), "INVENTORY", payload.Inventory{DeviceID: dev, Seq: seq, Kind: "full", CollectedAt: e.now - 10000 + seq*100,
		Boot: payload.Boot{ID: "b1", Time: 100}, Sections: sections})
	if _, err := e.in.Inventory(e.ctx, dev, env); err != nil {
		e.t.Fatalf("inventory %d: %v", seq, err)
	}
}

func wuRow(i int, sev any) map[string]any {
	return map[string]any{"update_id": fmt.Sprintf("%08x-0000-4000-8000-000000000000", i), "kb": fmt.Sprintf("KB50%05d", i),
		"title": fmt.Sprintf("Update %d <b>", i), "categories": []any{"Security Updates"}, "severity": sev, "size": 1000, "reboot": "may"}
}

func wuaScan(truncated bool, rows ...map[string]any) map[string]any {
	ups := []any{}
	for _, r := range rows {
		ups = append(ups, r)
	}
	return map[string]any{"source_used": "wsus", "source_endpoint": "https://wsus.example.test:8531", "held_back": map[string]any{"deferral_active": false},
		"truncated": truncated, "updates": ups}
}

func pkgList(known bool, rows ...map[string]any) map[string]any {
	ups := []any{}
	for _, r := range rows {
		ups = append(ups, r)
	}
	return map[string]any{"manager": "apt", "updates": ups, "security_known": known, "truncated": false, "repos_refused": []any{},
		"learned_hosts": []any{}}
}

func pkgRow(name string, sec bool) map[string]any {
	return map[string]any{"name": name, "from": "1.0-1", "to": "1.0-2", "security": sec}
}

func wuaInstall(kbs ...string) map[string]any {
	ups := []any{}
	for i, kb := range kbs {
		ups = append(ups, map[string]any{"kb": kb, "update_id": fmt.Sprintf("%08x-1111-4000-8000-000000000000", i), "result": "installed"})
	}
	return map[string]any{"source_used": "wu", "source_endpoint": nil, "counts": map[string]any{"failed": 0, "installed": len(kbs),
		"not_applicable": 0, "staged_by_os": 0}, "reboot_required": false, "truncated": false, "updates": ups}
}

func pkgUpgrade() map[string]any {
	return map[string]any{"manager": "apt", "scope": "security", "installed": []any{map[string]any{"name": "openssl", "from": "1", "to": "2"}},
		"failed": []any{}, "truncated": false, "reboot_required": false, "audit": map[string]any{"interrupted": false, "repaired": false},
		"repos_refused": []any{}, "learned_hosts": []any{}}
}

type scanState struct {
	job                     string
	scannedAt               sql.NullInt64
	crit, sec, other, total sql.NullInt64
	exact, known            sql.NullBool
	changed, failedAt       sql.NullInt64
	failure                 sql.NullString
	listed                  int
}

func (e *env) scan(dev string) scanState {
	e.t.Helper()
	var s scanState
	var job sql.NullString
	if err := e.f.DB.QueryRow(`SELECT job_id, scanned_at, n_critical, n_security, n_other, n_total, exact, security_known, changed_since,
		last_failed_at, last_failure, (SELECT COUNT(*) FROM device_missing WHERE device_id = ?) FROM device_scan WHERE device_id = ?`, dev, dev).Scan(
		&job, &s.scannedAt, &s.crit, &s.sec, &s.other, &s.total, &s.exact, &s.known, &s.changed, &s.failedAt, &s.failure, &s.listed); err != nil {
		e.t.Fatal(err)
	}
	s.job = job.String
	return s
}

func n(v int64) sql.NullInt64 { return sql.NullInt64{Int64: v, Valid: true} }

// TestScans: newest wins, an older scan is ignored, a failed or invalid scan keeps the list and is noted, a
// truncated list without counts isn't exact, the day's row follows the newest scan of the day; Linux security unknown.
func TestScans(t *testing.T) {
	e := newEnv(t)
	t0 := e.now - 1000
	a := e.result("lab.wua.scan", e.win, "finished", t0, wuaScan(false, wuRow(1, "Critical"), wuRow(2, "Important")))
	if s := e.scan(e.win); s.job != a || s.crit != n(1) || s.sec != n(1) || s.other != n(0) || s.total != n(2) || !s.exact.Bool || s.listed != 2 || s.known.Valid {
		t.Fatalf("first scan: %+v", s)
	}
	b := e.result("lab.wua.scan", e.win, "finished", t0+500, wuaScan(false, wuRow(3, "Low"), wuRow(4, nil), wuRow(5, "Moderate")))
	e.result("lab.wua.scan", e.win, "finished", t0+200, wuaScan(false, wuRow(6, "Critical"))) // older: ignored
	e.result("lab.wua.scan", e.win, "failed", t0+600, map[string]any{"source_used": "wu", "source_endpoint": nil,
		"held_back": map[string]any{"deferral_active": false}, "truncated": false, "reason": "timeout", "updates": []any{}})
	bad := wuaScan(false, wuRow(7, "Bogus")) // fails the schema: structured_valid false
	e.result("lab.wua.scan", e.win, "finished", t0+700, bad)
	s := e.scan(e.win)
	if s.job != b || s.crit != n(0) || s.sec != n(2) || s.other != n(1) || s.listed != 3 || s.failedAt != n(t0+700) ||
		s.failure.String != "structured result invalid" {
		t.Fatalf("after older, failed and invalid scans: %+v", s)
	}
	var ids string
	e.f.DB.QueryRow("SELECT GROUP_CONCAT(kb ORDER BY ord) FROM device_missing WHERE device_id = ?", e.win).Scan(&ids)
	if ids != "KB5000003,KB5000004,KB5000005" {
		t.Fatalf("list %s", ids)
	}
	var rows int
	var sec sql.NullInt64
	var at int64
	e.f.DB.QueryRow("SELECT COUNT(*), MAX(n_security), MAX(scanned_at) FROM patch_daily WHERE device_id = ? AND day = ?", e.win,
		time.Unix(t0, 0).UTC().Format(time.DateOnly)).Scan(&rows, &sec, &at)
	if day := time.Unix(t0+500, 0).UTC().Format(time.DateOnly); day == time.Unix(t0, 0).UTC().Format(time.DateOnly) && (rows != 1 || sec != n(2) || at != t0+500) {
		t.Fatalf("daily row: %d %v %d", rows, sec, at)
	}
	// A truncated list without counts: 100 rows listed, numbers are lower bounds.
	var many []map[string]any
	for i := range 100 {
		many = append(many, wuRow(100+i, "Important"))
	}
	e.result("lab.wua.scan", e.win, "finished", t0+800, wuaScan(true, many...))
	if s := e.scan(e.win); s.exact.Bool || s.total != n(100) || s.listed != 100 || s.failedAt != n(t0+700) {
		t.Fatalf("truncated: %+v", s)
	}

	// Linux: security not known → NULL, everything other; then known.
	e.result("lab.pkg.list", e.lin, "finished", t0, pkgList(false, pkgRow("openssl", true), pkgRow("vim", false)))
	if s := e.scan(e.lin); s.crit.Valid || s.sec.Valid || s.other != n(2) || !s.known.Valid || s.known.Bool {
		t.Fatalf("pkg unknown: %+v", s)
	}
	fl, err := patchstate.Fleet(e.ctx, e.f.DB, time.Unix(e.now, 0))
	if err != nil {
		t.Fatal(err)
	}
	st := map[string]string{}
	for _, r := range fl {
		st[r.DeviceID] = r.Status
	}
	if st[e.lin] != patchstate.StatusUnknown || st[e.win] != patchstate.StatusMissingSecurity {
		t.Fatalf("statuses %v", st)
	}
	e.result("lab.pkg.list", e.lin, "finished", t0+10, pkgList(true, pkgRow("openssl", true), pkgRow("vim", false)))
	var secCol sql.NullBool
	e.f.DB.QueryRow("SELECT security FROM device_missing WHERE device_id = ? AND name = 'openssl'", e.lin).Scan(&secCol)
	if s := e.scan(e.lin); s.sec != n(1) || s.other != n(1) || !secCol.Bool {
		t.Fatalf("pkg known: %+v %v", s, secCol)
	}
}

// TestChangedSince: a finished install after the scan marks the list stale, a newer scan clears it, a scan older
// than the install keeps it.
func TestChangedSince(t *testing.T) {
	e := newEnv(t)
	t0 := e.now - 1000
	e.result("lab.pkg.list", e.lin, "finished", t0, pkgList(true, pkgRow("openssl", true)))
	e.result("lab.pkg.upgrade", e.lin, "finished", t0+100, pkgUpgrade())
	if s := e.scan(e.lin); s.changed != n(t0+100) {
		t.Fatalf("after upgrade: %+v", s)
	}
	e.result("lab.pkg.list", e.lin, "finished", t0+50, pkgList(true)) // newer than the stored scan, older than the upgrade
	if s := e.scan(e.lin); s.changed != n(t0+100) || s.listed != 0 {
		t.Fatalf("scan before the upgrade: %+v", s)
	}
	e.result("lab.pkg.list", e.lin, "finished", t0+200, pkgList(true))
	if s := e.scan(e.lin); s.changed.Valid {
		t.Fatalf("new scan didn't clear: %+v", s)
	}
	// An install on a device never scanned doesn't make it scanned.
	e.result("lab.wua.install", e.win, "finished", t0, wuaInstall("KB5000001"))
	if s := e.scan(e.win); s.scannedAt.Valid || s.changed.Valid {
		t.Fatalf("install without a scan: %+v", s)
	}
	d, err := patchstate.Device(e.ctx, e.f.DB, e.win, time.Unix(e.now, 0))
	if err != nil || d.Status != patchstate.StatusNeverScanned || d.Scan != nil {
		t.Fatalf("device: %v %+v", err, d)
	}
}

type kbRow struct {
	baseline bool
	first    int64
	removed  sql.NullInt64
	job      sql.NullString
}

func (e *env) kbs(dev string) map[string]kbRow {
	rows, err := e.f.DB.Query("SELECT kb, baseline, first_seen_at, removed_at, installed_job FROM device_kbs WHERE device_id = ?", dev)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]kbRow{}
	for rows.Next() {
		var kb string
		var r kbRow
		rows.Scan(&kb, &r.baseline, &r.first, &r.removed, &r.job)
		out[kb] = r
	}
	return out
}

func winInv(ubr int, qfe ...string) map[string]any {
	s := map[string]any{"os": map[string]any{"family": "windows", "build": map[string]any{"major": 10, "minor": 0, "build": 26100, "ubr": ubr},
		"edition": "Professional", "display_version": "24H2", "product_name": "Windows 11 Pro"},
		"reboot_pending": map[string]any{"pending": true, "sources": []any{"cbs_reboot_pending"}}}
	if qfe != nil {
		s["updates"] = map[string]any{"qfe": qfe}
	}
	return s
}

// TestKBsAndOS: first-seen, baseline, removed, returns, the installed job linked in both arrival orders, an
// inventory without a hotfix list changes no KB; OS history on build and kernel changes, none for the first.
func TestKBsAndOS(t *testing.T) {
	e := newEnv(t)
	e.inventory(e.win, 1, winInv(1000, "KB5000001", "KB5000002"))
	// Result first, inventory after.
	j3 := e.result("lab.wua.install", e.win, "finished", e.now-5000, wuaInstall("KB5000003"))
	e.inventory(e.win, 2, winInv(2000, "KB5000001", "KB5000003"))
	k := e.kbs(e.win)
	if !k["KB5000001"].baseline || !k["KB5000002"].baseline || k["KB5000003"].baseline || k["KB5000003"].job.String != j3 ||
		!k["KB5000002"].removed.Valid || k["KB5000001"].removed.Valid {
		t.Fatalf("after inventory 2: %+v", k)
	}
	e.inventory(e.win, 3, winInv(2000)) // no updates section: nothing removed
	e.inventory(e.win, 4, winInv(2000, "KB5000001", "KB5000002", "KB5000003", "KB5000004"))
	k = e.kbs(e.win)
	if k["KB5000002"].removed.Valid || k["KB5000002"].first != e.now-10000+100 || k["KB5000003"].removed.Valid || k["KB5000004"].job.Valid {
		t.Fatalf("after inventory 4: %+v", k)
	}
	// Inventory first, result after.
	j4 := e.result("lab.wua.install", e.win, "finished", e.now-3000, wuaInstall("KB5000004"))
	if k = e.kbs(e.win); k["KB5000004"].job.String != j4 || k["KB5000004"].baseline {
		t.Fatalf("inventory first: %+v", k["KB5000004"])
	}
	var hist int
	var oldB, newB string
	e.f.DB.QueryRow("SELECT COUNT(*), MAX(old_build), MAX(new_build) FROM device_os_history WHERE device_id = ?", e.win).Scan(&hist, &oldB, &newB)
	if hist != 1 || oldB != "10.0.26100.1000" || newB != "10.0.26100.2000" {
		t.Fatalf("history %d %s %s", hist, oldB, newB)
	}
	// Linux: kernel change.
	lin := func(kernel string) map[string]any {
		return map[string]any{"os": map[string]any{"family": "linux", "id": "ubuntu", "version": "24.04", "kernel": kernel},
			"reboot_pending": map[string]any{"pending": false, "sources": []any{}}}
	}
	e.inventory(e.lin, 1, lin("6.8.0-40-generic"))
	e.inventory(e.lin, 2, lin("6.8.0-40-generic"))
	e.inventory(e.lin, 3, lin("6.8.0-41-generic"))
	e.f.DB.QueryRow("SELECT COUNT(*) FROM device_os_history WHERE device_id = ?", e.lin).Scan(&hist)
	if hist != 1 {
		t.Fatalf("linux history %d", hist)
	}

	d, err := patchstate.Device(e.ctx, e.f.DB, e.win, time.Unix(e.now, 0))
	if err != nil {
		t.Fatal(err)
	}
	if d.OS != "Windows 11 Pro 24H2" || d.Build != "10.0.26100.2000" || !d.RebootPending || len(d.RebootSources) != 1 || len(d.KBs) != 4 ||
		len(d.History) != 1 || d.Status != patchstate.StatusNeverScanned {
		t.Fatalf("device detail: %+v", d)
	}
	for _, kb := range d.KBs {
		if kb.KB == "KB5000004" && (kb.InstalledJob != j4 || kb.InstalledAt != e.now-3000) {
			t.Fatalf("detail KB: %+v", kb)
		}
	}
	if _, err := patchstate.Device(e.ctx, e.f.DB, "01928f3e-0000-7000-8000-0000000000dd", time.Unix(e.now, 0)); !errors.Is(err, patchstate.ErrNotFound) {
		t.Fatalf("unknown device: %v", err)
	}
}

// TestReadAPI: Fleet, ByUpdate (a hostile title kept as data), Device and Summary over two devices.
func TestReadAPI(t *testing.T) {
	e := newEnv(t)
	t0 := e.now - 3600
	e.result("lab.wua.scan", e.win, "finished", t0, wuaScan(false, wuRow(1, "Critical"), wuRow(2, nil)))
	e.result("lab.pkg.list", e.lin, "finished", t0, pkgList(true, pkgRow("openssl", true), pkgRow("vim", false)))
	now := time.Unix(e.now, 0)
	fl, err := patchstate.Fleet(e.ctx, e.f.DB, now)
	if err != nil || len(fl) != 2 {
		t.Fatalf("fleet: %v %d", err, len(fl))
	}
	for _, r := range fl {
		switch r.DeviceID {
		case e.win:
			if r.Status != patchstate.StatusMissingCritical || r.Scan.Source != "wsus" || r.Scan.Endpoint == "" || *r.Scan.Critical != 1 || r.Scan.Listed != 2 {
				t.Errorf("win row %+v %+v", r, r.Scan)
			}
		case e.lin:
			if r.Status != patchstate.StatusMissingSecurity || r.Scan.Critical != nil || *r.Scan.Security != 1 || r.Hostname != "test" {
				t.Errorf("linux row %+v", r)
			}
		}
	}
	ups, err := patchstate.ByUpdate(e.ctx, e.f.DB)
	if err != nil || len(ups) != 4 {
		t.Fatalf("by update: %v %+v", err, ups)
	}
	if ups[0].Severity != "Critical" || ups[0].Title != "Update 1 <b>" || !ups[0].NeedsRestart() || len(ups[0].Devices) != 1 ||
		ups[0].Devices[0].Hostname != "WIN11-HOST" || ups[2].Kind != patchstate.KindPkg || ups[2].Name != "openssl" || ups[2].Manager != "apt" {
		t.Fatalf("by update order: %+v", ups)
	}
	sum, err := patchstate.Summary(e.ctx, e.f.DB, now)
	if err != nil || sum.Devices != 2 || sum.ByStatus[patchstate.StatusMissingCritical] != 1 || len(sum.Days) != 14 {
		t.Fatalf("summary: %v %+v", err, sum)
	}
	if last := sum.Days[13]; last.Scanned != 2 || last.MissingSecurity != 2 || last.MissingCritical != 1 {
		t.Fatalf("today: %+v", last)
	}
	// The option moves the device to scan_too_old.
	if err := patchstate.SetOption(e.ctx, e.f.DB, "user:t", 3600); err != nil {
		t.Fatal(err)
	}
	d, _ := patchstate.Device(e.ctx, e.f.DB, e.win, now.Add(10*time.Second))
	if d.Status != patchstate.StatusScanTooOld || len(d.Missing) != 2 || len(d.Days) != 1 {
		t.Fatalf("too old: %+v", d)
	}
}

func TestOption(t *testing.T) {
	e := newEnv(t)
	if v, err := patchstate.Option(e.ctx, e.f.DB); err != nil || v != patchstate.DefaultScanMaxAge {
		t.Fatalf("default %d %v", v, err)
	}
	for _, c := range []struct {
		v  int64
		ok bool
	}{{3599, false}, {31536001, false}, {-1, false}, {3600, true}, {31536000, true}, {86400 * 5, true}} {
		err := patchstate.SetOption(e.ctx, e.f.DB, "user:admin", c.v)
		if (err == nil) != c.ok || !c.ok && !errors.Is(err, patchstate.ErrOptionRange) {
			t.Errorf("%d: %v", c.v, err)
		}
	}
	var audits int
	var data string
	e.f.DB.QueryRow("SELECT COUNT(*), MAX(data) FROM audit_log WHERE action = 'option.set' AND object_ref = 'scan_max_age_s' AND actor = 'user:admin'").Scan(&audits, &data)
	if v, _ := patchstate.Option(e.ctx, e.f.DB); v != 86400*5 || audits != 3 {
		t.Fatalf("value %d, %d audit rows", v, audits)
	}
}

// snapshot is every patch-state table's content, for comparing.
func snapshot(t *testing.T, d *sql.DB) string {
	var b strings.Builder
	for _, q := range []string{
		"SELECT device_id, kind, job_id, scanned_at, n_critical, n_security, n_other, n_total, exact, changed_since, last_change_at, last_failed_at, last_failure FROM device_scan ORDER BY device_id",
		"SELECT device_id, ord, kind, update_id, kb, name, security FROM device_missing ORDER BY device_id, ord",
		"SELECT day, device_id, n_critical, n_security, n_other, scanned_at FROM patch_daily ORDER BY day, device_id",
		"SELECT device_id, inventory_seq, build, kernel, reboot_pending, kbs_seen FROM device_os ORDER BY device_id",
		"SELECT device_id, kb, baseline, removed_at, installed_job FROM device_kbs ORDER BY device_id, kb",
		"SELECT device_id, kb, job_id, finished_at FROM kb_installs ORDER BY device_id, kb, job_id",
	} {
		rows, err := d.Query(q)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			v := make([]any, len(cols))
			p := make([]any, len(cols))
			for i := range v {
				p[i] = &v[i]
			}
			rows.Scan(p...)
			for _, x := range v {
				if bs, ok := x.([]byte); ok {
					x = string(bs)
				}
				fmt.Fprintf(&b, "%v|", x)
			}
			b.WriteString("\n")
		}
		rows.Close()
		b.WriteString("--\n")
	}
	return b.String()
}

// TestBackfill: state built by the intake, wiped, is rebuilt the same from job_results and inventory_latest; a
// second run does nothing. (KB history starts at the backfilled inventory: its KBs are all baseline.)
func TestBackfill(t *testing.T) {
	e := newEnv(t)
	t0 := e.now - 1000
	e.result("lab.wua.scan", e.win, "finished", t0, wuaScan(false, wuRow(1, "Critical")))
	e.result("lab.wua.scan", e.win, "finished", t0+100, wuaScan(false, wuRow(2, "Low")))
	e.result("lab.wua.scan", e.win, "failed", t0+200, map[string]any{"source_used": "wu", "source_endpoint": nil,
		"held_back": map[string]any{"deferral_active": false}, "truncated": false, "reason": "update_server_unavailable", "updates": []any{}})
	e.result("lab.wua.install", e.win, "finished", t0+300, wuaInstall("KB5000009"))
	e.result("lab.pkg.list", e.lin, "finished", t0, pkgList(false, pkgRow("vim", false)))
	e.inventory(e.win, 1, winInv(1000, "KB5000001", "KB5000009"))
	before := snapshot(t, e.f.DB)

	admin := adminDB(t, e.f.DSN)
	for _, tb := range []string{"device_scan", "device_missing", "patch_daily", "device_os", "device_os_history", "device_kbs", "kb_installs"} {
		if _, err := admin.Exec("DELETE FROM " + tb); err != nil {
			t.Fatal(err)
		}
	}
	st, err := patchstate.Backfill(e.ctx, e.f.DB)
	if err != nil {
		t.Fatal(err)
	}
	if st.Devices != 2 || st.Results != 5 || st.Inventories != 1 {
		t.Fatalf("stats %+v", st)
	}
	if after := snapshot(t, e.f.DB); after != before {
		t.Fatalf("backfill differs:\n%s\nwant:\n%s", after, before)
	}
	st, err = patchstate.Backfill(e.ctx, e.f.DB)
	if err != nil || st != (patchstate.BackfillStats{}) {
		t.Fatalf("second run: %v %+v", err, st)
	}
	if after := snapshot(t, e.f.DB); after != before {
		t.Fatal("second run changed the state")
	}
}

// adminDB opens the test database with the privileged test account (the fixture's handle may be the run-time
// account under MMP_TEST_GRANTS=1, which may not delete these rows).
func adminDB(t *testing.T, dsn string) *sql.DB {
	base := strings.TrimSuffix(os.Getenv("MMP_TEST_DSN"), "/") + "/"
	d, err := sql.Open("mysql", base+dsn[strings.LastIndex(dsn, "/")+1:])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

// TestScanCountsThroughIntake: a signed wua.scan and a pkg.list_updates result carrying counts (more found than
// listed, truncated) go through the real intake, schema check included, and the stored totals are the exact counts
// while only the listed rows are kept.
func TestScanCountsThroughIntake(t *testing.T) {
	e := newEnv(t)
	t0 := e.now - 1000
	var rows []map[string]any
	for i := range 100 {
		rows = append(rows, wuRow(200+i, "Important"))
	}
	scan := wuaScan(true, rows...)
	scan["counts"] = map[string]any{"critical": 9, "important": 150, "moderate": 40, "low": 10, "unrated": 5}
	e.result("lab.wua.scan", e.win, "finished", t0, scan)
	s := e.scan(e.win)
	if !s.exact.Bool || s.crit != n(9) || s.sec != n(200) || s.other != n(5) || s.total != n(214) || s.listed != 100 || s.failedAt.Valid {
		t.Fatalf("wua scan with counts: %+v", s)
	}

	var prows []map[string]any
	for i := range 500 {
		prows = append(prows, pkgRow(fmt.Sprintf("pkg%03d", i), i < 30))
	}
	list := pkgList(true, prows...)
	list["truncated"] = true
	list["counts"] = map[string]any{"security": 40, "other": 560}
	e.result("lab.pkg.list", e.lin, "finished", t0, list)
	s = e.scan(e.lin)
	if !s.exact.Bool || s.crit.Valid || s.sec != n(40) || s.other != n(560) || s.total != n(600) || s.listed != 500 || s.failedAt.Valid {
		t.Fatalf("pkg list with counts: %+v", s)
	}
}

// TestClassificationThroughIntake: a current client's wua.scan with classification per update and an older client's
// without it (derived from the English names; NULL for a localized one) go through the real intake, schema check
// included; Device and ByUpdate read it into Update.Class. The status and counts stay by severity.
func TestClassificationThroughIntake(t *testing.T) {
	e := newEnv(t)
	t0 := e.now - 1000
	r1, r2, r3 := wuRow(1, nil), wuRow(2, "Important"), wuRow(3, nil)
	r1["categories"], r1["classification"] = []any{"Definitionsuppdateringar", "Microsoft Defender Antivirus"}, "definition"
	r2["classification"] = "security"
	r3["categories"], r3["classification"] = []any{"Windows 11"}, "other"
	e.result("lab.wua.scan", e.win, "finished", t0, wuaScan(false, r1, r2, r3))
	classes := func(dev string) string {
		var s sql.NullString
		e.f.DB.QueryRow("SELECT GROUP_CONCAT(COALESCE(classification, '-') ORDER BY ord) FROM device_missing WHERE device_id = ?", dev).Scan(&s)
		return s.String
	}
	if got := classes(e.win); got != "definition,security,other" {
		t.Fatalf("new client: %s", got)
	}
	if s := e.scan(e.win); s.crit != n(0) || s.sec != n(1) || s.other != n(2) {
		t.Fatalf("counts: %+v", s)
	}
	d, err := patchstate.Device(e.ctx, e.f.DB, e.win, time.Unix(e.now, 0))
	if err != nil || len(d.Missing) != 3 || d.Missing[0].Class != patchstate.ClassDefinition || d.Missing[1].Class != patchstate.ClassSecurity ||
		d.Missing[2].Class != patchstate.ClassOther || d.Status != patchstate.StatusMissingSecurity {
		t.Fatalf("device: %v %+v", err, d)
	}

	// An older client: no classification member.
	o1, o2, o3 := wuRow(4, nil), wuRow(5, "Critical"), wuRow(6, nil)
	o1["categories"] = []any{"EU Browser Choice Update-For Europe Only", "Update Rollups", "Windows Server 2016"}
	o3["categories"] = []any{"Säkerhetsuppdateringar", "Windows 10"}
	e.result("lab.wua.scan", e.win, "finished", t0+100, wuaScan(false, o1, o2, o3))
	if got := classes(e.win); got != "update_rollup,security,-" {
		t.Fatalf("old client: %s", got)
	}
	ups, err := patchstate.ByUpdate(e.ctx, e.f.DB)
	if err != nil || len(ups) != 3 {
		t.Fatalf("by update: %v %+v", err, ups)
	}
	got := map[string]string{}
	for _, u := range ups {
		got[u.KB] = u.Class
	}
	if got["KB5000004"] != patchstate.ClassUpdateRollup || got["KB5000005"] != patchstate.ClassSecurity || got["KB5000006"] != "" {
		t.Fatalf("by update classes: %v", got)
	}
	// pkg rows have none.
	e.result("lab.pkg.list", e.lin, "finished", t0, pkgList(true, pkgRow("openssl", true)))
	if got := classes(e.lin); got != "-" {
		t.Fatalf("pkg: %s", got)
	}
}

// TestClassificationMigrationBackfill: the one-time UPDATE of migration 0025 fills stored wua rows from their English
// category names (the first in the order of Classifications, as parseScan does) and leaves localized names and pkg
// rows NULL.
func TestClassificationMigrationBackfill(t *testing.T) {
	e := newEnv(t)
	admin := adminDB(t, e.f.DSN) // the migration runs with the migration account, not the run-time one
	b, err := os.ReadFile("../db/migrations/0025_update_classification.sql")
	if err != nil {
		t.Fatal(err)
	}
	i := strings.Index(string(b), "UPDATE device_missing")
	if i < 0 {
		t.Fatal("no UPDATE in migration 0025")
	}
	update := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(string(b[i:])), ";"))
	for j, c := range []string{`["Security Updates","Windows Server 2016"]`, `["Definition Updates","Microsoft Defender Antivirus"]`,
		`["EU Browser Choice Update-For Europe Only","Update Rollups","Windows Server 2016"]`, `["Säkerhetsuppdateringar","Windows 10"]`,
		`["Updates","Critical Updates"]`, `[]`, `["Drivers"]`} {
		if _, err := admin.Exec(`INSERT INTO device_missing (device_id, ord, kind, update_id, title, categories) VALUES (?, ?, 'wua', ?, 't', ?)`,
			e.win, j, fmt.Sprintf("%08x-0000-4000-8000-000000000000", j), c); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := admin.Exec(`INSERT INTO device_missing (device_id, ord, kind, name, to_version) VALUES (?, 0, 'pkg', 'vim', '2')`, e.lin); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(update); err != nil {
		t.Fatalf("backfill: %v", err)
	}
	var got string
	admin.QueryRow("SELECT GROUP_CONCAT(COALESCE(classification, '-') ORDER BY device_id = ?, ord) FROM device_missing", e.lin).Scan(&got)
	if got != "security,definition,update_rollup,-,critical,-,drivers,-" {
		t.Fatalf("backfill: %s", got)
	}
}
