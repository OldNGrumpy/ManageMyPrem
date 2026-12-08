// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package patchstate_test

import (
	"database/sql"
	"encoding/json"
	"log"
	"strings"
	"testing"
	"time"

	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/server/internal/jobs"
	"mmp/server/internal/patchstate"
)

// The scan after an install: the intake records the wish (scan_followups), the worker's tick creates the scan.

func (e *env) followUps() *patchstate.FollowUps {
	return &patchstate.FollowUps{DB: e.f.DB, Creator: e.f.Creator, Now: time.Now, Log: log.New(&strings.Builder{}, "", 0)}
}

// tick runs the worker's part once and returns the number of scan jobs created.
func (e *env) tick() int {
	e.t.Helper()
	n, err := e.followUps().Tick(e.ctx)
	if err != nil {
		e.t.Fatalf("tick: %v", err)
	}
	return n
}

// job creates a job of task on dev as delivered (so a RESULT may come) and returns its ID and digest.
func (e *env) job(task, dev string) (string, string) {
	e.t.Helper()
	id, digest, err := e.f.Creator.Create(e.ctx, jobs.Request{DeviceID: dev, TaskDigest: e.f.Tasks[task], CreatedBy: "t"})
	if err != nil {
		e.t.Fatal(err)
	}
	e.deliver(id)
	return id, digest
}

func (e *env) deliver(id string) {
	e.t.Helper()
	if _, err := e.f.DB.Exec("UPDATE jobs SET state = 'delivered' WHERE job_id = ?", id); err != nil {
		e.t.Fatal(err)
	}
}

// signedResult is one signed RESULT of job id in any state, with the members the schema wants for that state.
func (e *env) signedResult(dev, id, digest, taskDigest, state string, finished int64, structured map[string]any) []byte {
	e.t.Helper()
	boot := payload.Boot{ID: "b1", Time: 100}
	r := payload.Result{JobID: id, RunID: ids.NewUUIDv7(), DeviceID: dev, TaskDigest: taskDigest, JobDigest: digest, Boot: boot, State: state}
	switch state {
	case "finished", "failed", "interrupted":
		r.StartedBoot, r.StartedAt, r.FinishedAt = &boot, &finished, &finished
		if structured != nil {
			r.Structured = structured
		}
	case "refused":
		r.RefusalCode = "E_WINDOW"
	}
	if state == "finished" {
		exit, rb := int64(0), false
		r.ExitCode, r.RebootRequired = &exit, &rb
	}
	return e.f.SignAs(e.t, e.key(dev), "RESULT", r)
}

func (e *env) post(dev string, env []byte) {
	e.t.Helper()
	resp, err := e.in.Results(e.ctx, dev, []json.RawMessage{env})
	if err != nil || len(resp.Acked) != 1 {
		e.t.Fatalf("result not acked: %v %+v", err, resp)
	}
}

// run posts a RESULT of a new job of task on dev and returns the job ID.
func (e *env) run(task, dev, state string, finished int64, structured map[string]any) string {
	e.t.Helper()
	id, digest := e.job(task, dev)
	e.post(dev, e.signedResult(dev, id, digest, e.f.Tasks[task], state, finished, structured))
	return id
}

type follow struct {
	state, scanJob, note string
}

func (e *env) follow(trigger string) *follow {
	e.t.Helper()
	var f follow
	var job, note sql.NullString
	err := e.f.DB.QueryRow("SELECT state, scan_job, note FROM scan_followups WHERE trigger_job = ?", trigger).Scan(&f.state, &job, &note)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		e.t.Fatal(err)
	}
	f.scanJob, f.note = job.String, note.String
	return &f
}

type scanJob struct {
	id, task, digest, originRef, createdBy, state, mode string
	validity                                            int64
}

// scans lists the follow-up jobs of dev, oldest first.
func (e *env) scans(dev string) []scanJob {
	e.t.Helper()
	rows, err := e.f.DB.Query(`SELECT j.job_id, c.item_id, j.task_digest, j.origin_ref, j.created_by, j.state, j.mode, j.not_after - j.not_before
		FROM jobs j JOIN catalog_items c ON c.digest = j.task_digest WHERE j.origin = 'followup' AND j.device_id = ? ORDER BY j.created_at, j.job_id`, dev)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	var out []scanJob
	for rows.Next() {
		var s scanJob
		if err := rows.Scan(&s.id, &s.task, &s.digest, &s.originRef, &s.createdBy, &s.state, &s.mode, &s.validity); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, s)
	}
	return out
}

// end makes a job final without a RESULT (it ran out, say), so it no longer holds a follow-up back.
func (e *env) end(id string) {
	e.t.Helper()
	if _, err := e.f.DB.Exec("UPDATE jobs SET state = 'expired' WHERE job_id = ?", id); err != nil {
		e.t.Fatal(err)
	}
}

// TestFollowUpStates: a wua.install or pkg.upgrade that ran (finished, failed, interrupted) gets one scan job of
// the matching action, task and origin; one that never ran (refused, expired, cancelled) gets nothing.
func TestFollowUpStates(t *testing.T) {
	e := newEnv(t)
	t0 := e.now - 5000
	cases := []struct {
		task, state string
		structured  map[string]any
		want        bool
	}{
		{"lab.wua.install", "finished", wuaInstall("KB5000001"), true},
		{"lab.wua.install", "failed", nil, true},
		{"lab.wua.install", "interrupted", nil, true},
		{"lab.wua.install", "refused", nil, false},
		{"lab.wua.install", "expired", nil, false},
		{"lab.wua.install", "cancelled", nil, false},
		{"lab.pkg.upgrade", "finished", pkgUpgrade(), true},
		{"lab.pkg.upgrade", "failed", nil, true},
		{"lab.pkg.upgrade", "interrupted", nil, true},
		{"lab.pkg.upgrade", "refused", nil, false},
		{"lab.pkg.upgrade", "expired", nil, false},
		{"lab.pkg.upgrade", "cancelled", nil, false},
	}
	for i, c := range cases {
		dev, scanTask, action := e.win, "lab.wua.scan", "wua.scan"
		if strings.HasPrefix(c.task, "lab.pkg") {
			dev, scanTask, action = e.lin, "lab.pkg.list", "pkg.list_updates"
		}
		before := len(e.scans(dev))
		trig := e.run(c.task, dev, c.state, t0+int64(i)*10, c.structured)
		got := e.tick()
		f := e.follow(trig)
		if !c.want {
			if f != nil || got != 0 || len(e.scans(dev)) != before {
				t.Errorf("%s %s: a scan although it never ran (%+v, %d created)", c.task, c.state, f, got)
			}
			continue
		}
		ss := e.scans(dev)
		if got != 1 || len(ss) != before+1 || f == nil {
			t.Fatalf("%s %s: %d created, %d scans, row %+v", c.task, c.state, got, len(ss), f)
		}
		s := ss[len(ss)-1]
		if f.state != patchstate.FollowCreated || f.scanJob != s.id || s.task != scanTask || s.originRef != "followup:"+trig ||
			s.createdBy != "followup:"+trig || s.state != "ready" || s.mode != "none" || s.validity != patchstate.FollowUpValidity {
			t.Errorf("%s %s: row %+v job %+v", c.task, c.state, f, s)
		}
		var a string
		e.f.DB.QueryRow("SELECT action FROM scan_followups WHERE trigger_job = ?", trig).Scan(&a)
		if patchstate.ScanAction(map[string]string{"wua.install": "wua", "pkg.upgrade": "pkg"}[a]) != action {
			t.Errorf("%s: trigger action %s", c.task, a)
		}
		e.end(s.id)
	}
	// The audit names the follow-up as the creator.
	var n int
	e.f.DB.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'job.create' AND actor LIKE 'followup:%'").Scan(&n)
	if n != 6 {
		t.Errorf("%d job.create audit rows by followup:…, want 6", n)
	}
}

// TestFollowUpOnce: a duplicate RESULT, a second run of the same job and a reopened row (as after a restore that lost
// the row's state but kept the job) never make a second scan for one trigger; the follow-up's own result triggers
// nothing.
func TestFollowUpOnce(t *testing.T) {
	e := newEnv(t)
	t0 := e.now - 5000
	id, digest := e.job("lab.wua.install", e.win)
	env := e.signedResult(e.win, id, digest, e.f.Tasks["lab.wua.install"], "interrupted", t0, nil)
	e.post(e.win, env)
	e.post(e.win, env) // duplicate: acked, not stored
	if e.tick() != 1 {
		t.Fatal("no scan after the install")
	}
	e.post(e.win, env)
	e.post(e.win, e.signedResult(e.win, id, digest, e.f.Tasks["lab.wua.install"], "finished", t0+60, wuaInstall()))
	var rows int
	e.f.DB.QueryRow("SELECT COUNT(*) FROM scan_followups WHERE trigger_job = ?", id).Scan(&rows)
	if n := e.tick(); n != 0 || rows != 1 || len(e.scans(e.win)) != 1 {
		t.Fatalf("after a duplicate and a second run: %d created, %d rows, %d scans", n, rows, len(e.scans(e.win)))
	}
	// The row reopened while its job exists (uq_origin): closed with that job, no second one.
	s := e.scans(e.win)[0]
	if _, err := e.f.DB.Exec("UPDATE scan_followups SET state = 'open', scan_job = NULL WHERE trigger_job = ?", id); err != nil {
		t.Fatal(err)
	}
	if n := e.tick(); n != 0 || len(e.scans(e.win)) != 1 {
		t.Fatalf("reopened row: %d created", n)
	}
	if f := e.follow(id); f.state != patchstate.FollowCreated || f.scanJob != s.id {
		t.Fatalf("reopened row: %+v", f)
	}
	// The follow-up scan's own result: stored as the device's scan, wants nothing.
	e.deliver(s.id)
	var sd string
	e.f.DB.QueryRow("SELECT digest FROM jobs WHERE job_id = ?", s.id).Scan(&sd)
	e.post(e.win, e.signedResult(e.win, s.id, sd, s.digest, "finished", t0+120, wuaScan(false, wuRow(1, "Critical"))))
	e.f.DB.QueryRow("SELECT COUNT(*) FROM scan_followups").Scan(&rows)
	if n := e.tick(); n != 0 || rows != 1 || e.scan(e.win).job != s.id {
		t.Fatalf("the follow-up's own result: %d created, %d rows, scan %s", n, rows, e.scan(e.win).job)
	}
}

// TestFollowUpOpenAndCollapse: an open scan holds the wishes back (they wait); its result covers them. Two installs
// on one device get one scan, named after the newer one. A scan already stored after the install covers it too.
func TestFollowUpOpenAndCollapse(t *testing.T) {
	e := newEnv(t)
	t0 := e.now - 5000
	user, _, err := e.f.Creator.Create(e.ctx, jobs.Request{DeviceID: e.win, TaskDigest: e.f.Tasks["lab.wua.scan"], CreatedBy: "user:t"})
	if err != nil {
		t.Fatal(err)
	}
	a := e.run("lab.wua.install", e.win, "finished", t0, wuaInstall())
	b := e.run("lab.wua.install", e.win, "failed", t0+10, nil)
	if n := e.tick(); n != 0 || e.follow(a).state != patchstate.FollowOpen || e.follow(b).state != patchstate.FollowOpen {
		t.Fatalf("an open scan: %d created, %+v %+v", n, e.follow(a), e.follow(b))
	}
	// The open scan ends without a result: now one scan for both installs.
	e.end(user)
	if n := e.tick(); n != 1 {
		t.Fatalf("%d created for two installs", n)
	}
	ss := e.scans(e.win)
	fa, fb := e.follow(a), e.follow(b)
	if len(ss) != 1 || ss[0].originRef != "followup:"+b || fa.scanJob != ss[0].id || fb.scanJob != ss[0].id || fa.state != patchstate.FollowCreated {
		t.Fatalf("collapse: %+v %+v %+v", ss, fa, fb)
	}
	// A third install while that scan is open waits; the scan's result (after the install) covers it.
	c := e.run("lab.wua.install", e.win, "finished", t0+20, wuaInstall())
	if n := e.tick(); n != 0 || e.follow(c).state != patchstate.FollowOpen {
		t.Fatalf("while the follow-up is open: %d created, %+v", n, e.follow(c))
	}
	e.deliver(ss[0].id)
	var sd string
	e.f.DB.QueryRow("SELECT digest FROM jobs WHERE job_id = ?", ss[0].id).Scan(&sd)
	e.post(e.win, e.signedResult(e.win, ss[0].id, sd, ss[0].digest, "finished", t0+30, wuaScan(false)))
	if n := e.tick(); n != 0 {
		t.Fatalf("%d created although a scan after the install is stored", n)
	}
	if f := e.follow(c); f.state != patchstate.FollowCovered || f.scanJob != ss[0].id {
		t.Fatalf("covered: %+v", f)
	}
	// A wish whose install is older than the stored scan (it arrived late) is covered at once.
	late := e.run("lab.wua.install", e.win, "finished", t0+25, wuaInstall())
	if n := e.tick(); n != 0 || e.follow(late).state != patchstate.FollowCovered {
		t.Fatalf("late install: %d created, %+v", n, e.follow(late))
	}
	// A scan that ran after the install but whose job a restored DB lacks (its RESULT kept in quarantine) covers it.
	d := e.run("lab.wua.install", e.win, "finished", t0+40, wuaInstall())
	lost := e.signedResult(e.win, ids.NewUUIDv7(), "sha256:"+strings.Repeat("0", 64), e.f.Tasks["lab.wua.scan"], "finished", t0+50, wuaScan(false))
	if _, err := e.f.DB.Exec(`INSERT INTO results_quarantine (job_id, run_id, state, device_id, reason, received_at, envelope)
		VALUES (?, ?, 'finished', ?, 'recovery', NOW(6), ?)`, ids.NewUUIDv7(), ids.NewUUIDv7(), e.win, lost); err != nil {
		t.Fatal(err)
	}
	if n := e.tick(); n != 0 || e.follow(d).state != patchstate.FollowCovered || !strings.Contains(e.follow(d).note, "restored") {
		t.Fatalf("after a restore: %d created, %+v", n, e.follow(d))
	}
}

// TestFollowUpOption: off, nothing is recorded or created, and wishes recorded before are closed unused; the change
// is audited.
func TestFollowUpOption(t *testing.T) {
	e := newEnv(t)
	t0 := e.now - 5000
	if on, err := patchstate.ScanAfterInstall(e.ctx, e.f.DB); err != nil || !on {
		t.Fatalf("default: %v %v", on, err)
	}
	early := e.run("lab.pkg.upgrade", e.lin, "finished", t0, pkgUpgrade())
	if err := patchstate.SetScanAfterInstall(e.ctx, e.f.DB, "user:admin", false); err != nil {
		t.Fatal(err)
	}
	late := e.run("lab.pkg.upgrade", e.lin, "finished", t0+10, pkgUpgrade())
	if n := e.tick(); n != 0 || e.follow(late) != nil || len(e.scans(e.lin)) != 0 {
		t.Fatalf("off: %d created, %+v", n, e.follow(late))
	}
	if f := e.follow(early); f.state != patchstate.FollowSkipped || !strings.Contains(f.note, "turned off") {
		t.Fatalf("a wish from before: %+v", f)
	}
	if err := patchstate.SetScanAfterInstall(e.ctx, e.f.DB, "user:admin", true); err != nil {
		t.Fatal(err)
	}
	var n int
	var data string
	e.f.DB.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'option.set' AND object_ref = 'scan_after_install' AND actor = 'user:admin'").Scan(&n)
	e.f.DB.QueryRow("SELECT data FROM audit_log WHERE action = 'option.set' AND object_ref = 'scan_after_install' ORDER BY seq DESC LIMIT 1").Scan(&data)
	if n != 2 || !strings.Contains(data, `"old":false`) || !strings.Contains(data, `"value":true`) {
		t.Fatalf("audit: %d %s", n, data)
	}
	if on, _ := patchstate.ScanAfterInstall(e.ctx, e.f.DB); !on {
		t.Fatal("not on again")
	}
}

// TestFollowUpReboot: a finished system.reboot wants a scan when the stored scan is stale (an install since), of the
// stored scan's kind and task; without changed_since it wants nothing.
func TestFollowUpReboot(t *testing.T) {
	e := newEnv(t, append(append([]payload.Task{}, tasks...), builtin("lab.reboot", "system.reboot", "windows", "10.0", "change", "always"),
		builtin("lab.wua.scan.b", "wua.scan", "windows", "10.0", "read-only", "never"))...)
	t0 := e.now - 5000
	e.run("lab.wua.scan.b", e.win, "finished", t0, wuaScan(false, wuRow(1, "Critical")))
	if r := e.run("lab.reboot", e.win, "finished", t0+10, nil); e.follow(r) != nil {
		t.Fatal("a restart without an install since the scan wants a scan")
	}
	inst := e.run("lab.wua.install", e.win, "finished", t0+20, wuaInstall("KB5000001"))
	if e.scan(e.win).changed != n(t0+20) {
		t.Fatalf("changed_since %+v", e.scan(e.win).changed)
	}
	if e.tick() != 1 {
		t.Fatal("no scan after the install")
	}
	first := e.scans(e.win)[0]
	if first.task != "lab.wua.scan.b" || e.follow(inst).scanJob != first.id {
		t.Fatalf("the last scan's task: %+v", first)
	}
	e.end(first.id) // it never ran: the list is still stale
	r := e.run("lab.reboot", e.win, "finished", t0+30, nil)
	if f := e.follow(r); f == nil || f.state != patchstate.FollowOpen {
		t.Fatalf("restart with changed_since: %+v", f)
	}
	if e.tick() != 1 {
		t.Fatal("no scan after the restart")
	}
	ss := e.scans(e.win)
	if len(ss) != 2 || ss[1].task != "lab.wua.scan.b" || ss[1].originRef != "followup:"+r {
		t.Fatalf("after the restart: %+v", ss)
	}
	// A failed restart wants nothing.
	if f := e.follow(e.run("lab.reboot", e.win, "failed", t0+40, nil)); f != nil {
		t.Fatalf("failed restart: %+v", f)
	}
}

// TestFollowUpTaskChoice: the active version of the last scan's task, else the only one that fits, else none (closed
// with the reason).
func TestFollowUpTaskChoice(t *testing.T) {
	scanB := builtin("lab.wua.scan.b", "wua.scan", "windows", "10.0", "read-only", "never")
	ts := append(append([]payload.Task{}, tasks...), scanB)
	e := newEnv(t, ts...)
	t0 := e.now - 5000
	// Two fit and the device never scanned: none.
	a := e.run("lab.wua.install", e.win, "finished", t0, wuaInstall())
	if n := e.tick(); n != 0 {
		t.Fatalf("%d created with two candidates", n)
	}
	if f := e.follow(a); f.state != patchstate.FollowSkipped || !strings.Contains(f.note, "2 active tasks") {
		t.Fatalf("two candidates: %+v", f)
	}
	// The last scan ran lab.wua.scan.b: that one.
	e.run("lab.wua.scan.b", e.win, "finished", t0+10, wuaScan(false))
	b := e.run("lab.wua.install", e.win, "finished", t0+20, wuaInstall())
	if n := e.tick(); n != 1 || e.scans(e.win)[0].task != "lab.wua.scan.b" {
		t.Fatalf("last scan's task: %d %+v %+v", n, e.scans(e.win), e.follow(b))
	}
	e.end(e.scans(e.win)[0].id)
	// A new catalog replaces lab.wua.scan.b 1.0.0 by 2.0.0: the follow-up takes the active version.
	scanB2 := scanB
	scanB2.Version = "2.0.0"
	env2, d2, err := e.f.Keys.Task(scanB2)
	if err != nil {
		t.Fatal(err)
	}
	e.f.Import(t, env2)
	active := []string{e.f.Tasks["lab.uptime"], e.f.Tasks["lab.wua.scan"], e.f.Tasks["lab.wua.install"], e.f.Tasks["lab.pkg.list"],
		e.f.Tasks["lab.pkg.upgrade"], d2}
	cat, _ := e.f.Keys.Catalog(2, e.now-20, active)
	e.f.Import(t, cat)
	e.run("lab.wua.install", e.win, "finished", t0+30, wuaInstall())
	if n := e.tick(); n != 1 {
		t.Fatalf("replaced version: %d created", n)
	}
	if ss := e.scans(e.win); ss[1].digest != d2 {
		t.Fatalf("replaced version: %+v, want %s", ss[1], d2)
	}
	e.end(e.scans(e.win)[1].id)
	// No scan task for Windows in the catalog: none.
	cat3, _ := e.f.Keys.Catalog(3, e.now-10, []string{e.f.Tasks["lab.uptime"], e.f.Tasks["lab.wua.install"], e.f.Tasks["lab.pkg.list"],
		e.f.Tasks["lab.pkg.upgrade"]})
	e.f.Import(t, cat3)
	c := e.run("lab.wua.install", e.win, "finished", t0+40, wuaInstall())
	if n := e.tick(); n != 0 {
		t.Fatalf("no task: %d created", n)
	}
	if f := e.follow(c); f.state != patchstate.FollowSkipped || !strings.Contains(f.note, "no active task") {
		t.Fatalf("no task: %+v", f)
	}
	// The Linux device has exactly one: chosen although it never scanned.
	e.run("lab.pkg.upgrade", e.lin, "finished", t0, pkgUpgrade())
	if n := e.tick(); n != 1 || e.scans(e.lin)[0].task != "lab.pkg.list" {
		t.Fatalf("the only one: %d %+v", n, e.scans(e.lin))
	}
}

// TestFollowUpNotReadOnly: a scan task whose effective risk needs an approval, or isn't read-only, is never used: the
// wish is closed with the reason and no job is created.
func TestFollowUpNotReadOnly(t *testing.T) {
	e := newEnv(t,
		builtin("lab.wua.scan", "wua.scan", "windows", "10.0", "privileged", "never"),
		builtin("lab.wua.install", "wua.install", "windows", "10.0", "privileged", "may"),
		builtin("lab.pkg.list", "pkg.list_updates", "ubuntu", "22.04", "change", "never"),
		builtin("lab.pkg.upgrade", "pkg.upgrade", "ubuntu", "22.04", "privileged", "may"))
	t0 := e.now - 5000
	w := e.run("lab.wua.install", e.win, "finished", t0, wuaInstall())
	l := e.run("lab.pkg.upgrade", e.lin, "finished", t0, pkgUpgrade())
	if n := e.tick(); n != 0 || len(e.scans(e.win))+len(e.scans(e.lin)) != 0 {
		t.Fatalf("%d created", n)
	}
	if f := e.follow(w); f.state != patchstate.FollowSkipped || !strings.Contains(f.note, "approval") {
		t.Fatalf("privileged scan task: %+v", f)
	}
	if f := e.follow(l); f.state != patchstate.FollowSkipped || !strings.Contains(f.note, "isn't read-only") {
		t.Fatalf("change scan task: %+v", f)
	}
	// Nothing left open: the next tick is a no-op.
	var open int
	e.f.DB.QueryRow("SELECT COUNT(*) FROM scan_followups WHERE state = 'open'").Scan(&open)
	if open != 0 || e.tick() != 0 {
		t.Fatalf("%d rows open", open)
	}
}
