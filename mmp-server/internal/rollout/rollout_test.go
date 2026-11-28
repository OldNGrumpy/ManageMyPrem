// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package rollout_test

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/common/proto"
	"mmp/server/internal/db"
	"mmp/server/internal/fixture"
	"mmp/server/internal/ingest"
	"mmp/server/internal/jobs"
	"mmp/server/internal/rollout"
)

func TestAssign(t *testing.T) {
	var devs []string
	for i := range 20 {
		devs = append(devs, fmt.Sprintf("01928f3e-0000-7000-8000-%012d", i))
	}
	count := func(m map[string]int) [3]int {
		var c [3]int
		for _, r := range m {
			c[r]++
		}
		return c
	}
	a := rollout.Assign("r1", devs, nil, []int64{5, 25})
	if c := count(a); c != [3]int{1, 5, 14} {
		t.Fatalf("20 devices: %v", c)
	}
	// Ring 0 is the lowest hash; stable for the rollout ID, different for another.
	low := slices.MinFunc(devs, func(x, y string) int { return strings.Compare(rollout.Hash("r1", x), rollout.Hash("r1", y)) })
	if a[low] != 0 || !maps(a, rollout.Assign("r1", devs, nil, []int64{5, 25})) {
		t.Fatal("ring 0 not the lowest hash, or not stable")
	}
	if c := count(rollout.Assign("r1", devs[:3], nil, []int64{5, 25})); c != [3]int{1, 1, 1} {
		t.Fatalf("3 devices: %v", c)
	}
	if c := count(rollout.Assign("r1", devs[:1], nil, []int64{5, 25})); c != [3]int{1, 0, 0} {
		t.Fatalf("1 device: %v", c)
	}
	// Canary-tagged devices are ring 0, instead of the 5 %.
	c := count(rollout.Assign("r1", devs, map[string]bool{devs[3]: true, devs[7]: true}, []int64{5, 25}))
	if c != [3]int{2, 5, 13} {
		t.Fatalf("canaries: %v", c)
	}
	for n, want := range map[int64]int64{1: 1, 3: 1, 9: 1, 10: 1, 19: 1, 20: 2, 100: 10} {
		if got := rollout.Threshold(n, 10); got != want {
			t.Errorf("threshold %d: %d, want %d", n, got, want)
		}
	}
}

func maps(a, b map[string]int) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// ---- a fleet of stub devices against the real ingest paths

type dev struct {
	id                     string
	priv                   ed25519.PrivateKey
	boot                   payload.Boot
	sseq, hseq, iseq, runN int64
}

type env struct {
	t    *testing.T
	f    *fixture.Fixture
	in   *ingest.Ingester
	eng  *rollout.Engine
	now  int64
	devs []*dev
	ctx  context.Context
}

var wuaInstall = payload.Task{TaskID: "lab.wua.install", Version: "1.0.0", Name: "wua.install", OS: []payload.TaskOS{{Family: "windows", MinVersion: "10.0"}},
	Kind: "builtin", Action: "wua.install", Risk: "privileged", Reboot: "may", Network: "none", TimeoutS: 7200,
	Output: payload.TaskOutput{Format: "json"}, Params: map[string]payload.ParamSpec{
		"kbs":          {Type: "string_list", Items: &payload.ItemsSpec{Type: "string", Pattern: ptr("KB[0-9]{6,8}"), MaxLen: 10}, MaxItems: ptr(int64(100))},
		"all_security": {Type: "bool", Default: false}}}

var sysReboot = payload.Task{TaskID: "lab.reboot", Version: "1.0.0", Name: "system.reboot", OS: []payload.TaskOS{{Family: "windows", MinVersion: "10.0"}},
	Kind: "builtin", Action: "system.reboot", Risk: "change", Reboot: "always", Network: "none", TimeoutS: 3600,
	Output: payload.TaskOutput{Format: "json"}, Params: map[string]payload.ParamSpec{}}

func ptr[T any](v T) *T { return &v }

func newEnv(t *testing.T, n int, canary int) *env {
	f := fixture.New(t, wuaInstall, sysReboot)
	e := &env{t: t, f: f, in: &ingest.Ingester{DB: f.DB, InstallationID: f.Installation}, now: time.Now().Unix(), ctx: context.Background()}
	clock := func() time.Time { return time.Unix(e.now, 0) }
	f.Creator.Now = clock
	e.eng = &rollout.Engine{DB: f.DB, Creator: f.Creator, HealthMaxAgeS: 900, Now: clock}
	for i := range n {
		id, priv := f.AddDevice(t, fmt.Sprintf("win%02d", i), "windows")
		e.devs = append(e.devs, &dev{id: id, priv: priv, boot: payload.Boot{ID: fmt.Sprintf("boot-%d-1", i), Time: e.now - 86400}})
		if i < canary {
			f.DB.Exec("INSERT INTO device_tags (device_id, tag) VALUES (?, 'canary')", id)
		}
	}
	return e
}

func (e *env) ids() []string {
	var out []string
	for _, d := range e.devs {
		out = append(out, d.id)
	}
	return out
}

func (e *env) create(params map[string]any, pol rollout.Policy, auth string) string {
	id, err := e.eng.Create(e.ctx, rollout.CreateRequest{Name: "t", TaskDigest: e.f.Tasks["lab.wua.install"], Params: params, DeviceIDs: e.ids(),
		Policy: pol, Auth: auth, CreatedBy: "test"})
	if err != nil {
		e.t.Fatal(err)
	}
	e.eval(id)
	return id
}

func (e *env) eval(id string) *rollout.View {
	e.t.Helper()
	if err := e.eng.Evaluate(e.ctx, id); err != nil {
		e.t.Fatal(err)
	}
	v, err := rollout.Show(e.ctx, e.f.DB, id)
	if err != nil {
		e.t.Fatal(err)
	}
	return v
}

// approve stands in for mmp-approve: the ring's jobs leave awaiting_approval (the approvals package is tested on its
// own and in e2e).
func (e *env) approve(id string, ring int) {
	ref := fmt.Sprintf("rollout:%s:ring:%d", id, ring)
	res, err := e.f.DB.Exec("UPDATE jobs SET state = 'ready' WHERE origin_ref IN (?, ?) AND state = 'awaiting_approval'", ref, ref+":reboot")
	if n, _ := res.RowsAffected(); err != nil || n == 0 {
		e.t.Fatalf("approve ring %d: %v %d", ring, err, n)
	}
}

func (e *env) job(id string, d *dev) (string, string) {
	var job, digest string
	if err := e.f.DB.QueryRow(`SELECT j.job_id, j.digest FROM rollout_devices r JOIN jobs j ON j.job_id = r.job_id
		WHERE r.rollout_id = ? AND r.device_id = ?`, id, d.id).Scan(&job, &digest); err != nil {
		e.t.Fatalf("job of %s: %v", d.id, err)
	}
	return job, digest
}

func (e *env) deliver(id string, d *dev) {
	job, _ := e.job(id, d)
	db.Tx(e.ctx, e.f.DB, func(tx *sql.Tx) error { return jobs.MarkDelivered(e.ctx, tx, []string{job}, e.now) })
}

type outcome struct {
	counts       [4]int64 // installed, failed, not_applicable, staged_by_os
	reboot       bool
	rebootBefore bool // the RESULT is written after the reboot (C3, R153)
	queuedOnly   bool
}

func installResult(o outcome) map[string]any {
	ups := []any{}
	kinds := []string{"installed", "failed", "not_applicable", "staged_by_os"}
	for k, n := range o.counts {
		for i := range n {
			row := map[string]any{"kb": fmt.Sprintf("KB50%05d", k*100+int(i)), "update_id": fmt.Sprintf("%08x-0000-4000-8000-%012d", k, i),
				"result": kinds[k]}
			if kinds[k] == "failed" {
				row["hresult"], row["reason"] = "0x80246007", "download_failed"
			}
			if kinds[k] == "staged_by_os" {
				row["installed_by"] = "MoUpdateOrchestrator"
			}
			ups = append(ups, row)
		}
	}
	return map[string]any{"source_used": "wu", "source_endpoint": nil, "reboot_required": o.reboot, "truncated": false, "updates": ups,
		"counts": map[string]any{"installed": o.counts[0], "failed": o.counts[1], "not_applicable": o.counts[2], "staged_by_os": o.counts[3]}}
}

// finish delivers the device's job and sends its RESULTs through ingest.
func (e *env) finish(id string, d *dev, o outcome) {
	e.t.Helper()
	e.deliver(id, d)
	job, digest := e.job(id, d)
	d.runN++
	run := ids.NewUUIDv7()
	started := d.boot
	base := payload.Result{JobID: job, RunID: run, DeviceID: d.id, TaskDigest: e.f.Tasks["lab.wua.install"], JobDigest: digest, Boot: d.boot}
	q := base
	q.State = "queued"
	items := []json.RawMessage{e.f.SignAs(e.t, d.priv, "RESULT", q)}
	if !o.queuedOnly {
		r := base
		r.State, r.StartedBoot, r.ExitCode, r.RebootRequired = "finished", &started, ptr(int64(0)), ptr(o.reboot)
		r.StartedAt, r.FinishedAt = ptr(e.now-60), ptr(e.now)
		if o.rebootBefore {
			e.reboot(d)
			r.Boot = d.boot
		}
		r.Structured = installResult(o)
		items = append(items, e.f.SignAs(e.t, d.priv, "RESULT", r))
	}
	resp, err := e.in.Results(e.ctx, d.id, items)
	if err != nil || len(resp.Acked) != len(items) {
		e.t.Fatalf("results: %v %+v", err, resp)
	}
}

func (e *env) reboot(d *dev) {
	d.boot = payload.Boot{ID: fmt.Sprintf("%s-%d", d.id[len(d.id)-6:], e.now), Time: e.now - 30} // booted 30 s ago
}

// status sends a heartbeat with a signed STATUS in the device's current boot.
func (e *env) status(d *dev) {
	e.t.Helper()
	d.sseq++
	pub := d.priv.Public().(ed25519.PublicKey)
	st := e.f.SignAs(e.t, d.priv, "STATUS", payload.Status{DeviceID: d.id, Seq: d.sseq, ClientVersion: "t",
		ExecutorKey: payload.StatusKey{KeyID: ids.Ed25519KeyID(pub), Alg: "ed25519"}, QueuedJobs: payload.QueuedJobs{IDs: []string{}},
		ExecutorTime: e.now, TimeSync: payload.TimeSync{Source: "w32time", Synchronized: true}, Boot: d.boot, Warnings: []string{}, KeyStorage: "tpm"})
	if err := e.in.Heartbeat(e.ctx, d.id, &proto.HeartbeatRequest{AgentVersion: "t", Protocol: 1, AgentTime: e.now, Status: st}, e.now); err != nil {
		e.t.Fatal(err)
	}
}

// health sends a HEALTH sample collected now in the device's current boot.
func (e *env) health(d *dev, services map[string]bool) {
	e.t.Helper()
	d.hseq++
	svcs := []payload.ServiceActive{}
	for name, up := range services {
		svcs = append(svcs, payload.ServiceActive{Name: name, Active: up})
	}
	h := payload.Health{DeviceID: d.id, Seq: d.hseq, CollectedAt: e.now, Boot: d.boot, CPUPercent: ptr(int64(3)),
		Memory: payload.Memory{TotalBytes: 8 << 30, AvailableBytes: 4 << 30}, Disks: []payload.Disk{{Mount: "C:", TotalBytes: 100 << 30, FreeBytes: 50 << 30}},
		UptimeS: e.now - d.boot.Time, Services: svcs, TimeSync: payload.TimeSync{Source: "w32time", Synchronized: true}}
	resp, err := e.in.Health(e.ctx, d.id, []json.RawMessage{e.f.SignAs(e.t, d.priv, "HEALTH", h)})
	if err != nil || len(resp.AckedSeqs) != 1 {
		e.t.Fatalf("health: %v %+v", err, resp)
	}
}

// inventory sends a full INVENTORY collected now with the given installed KBs.
func (e *env) inventory(d *dev, qfe ...string) {
	e.t.Helper()
	d.iseq++
	inv := payload.Inventory{DeviceID: d.id, Seq: d.iseq, Kind: "full", CollectedAt: e.now, Boot: d.boot,
		Sections: map[string]any{"os": map[string]any{"build": map[string]any{"major": 10, "minor": 0, "build": 26100, "ubr": 7171}},
			"updates": map[string]any{"qfe": append([]string{}, qfe...)}}}
	if _, err := e.in.Inventory(e.ctx, d.id, e.f.SignAs(e.t, d.priv, "INVENTORY", inv)); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) healthy(d *dev) {
	e.health(d, map[string]bool{"mmp-agent": true})
	e.inventory(d)
}

func class(v *rollout.View, d *dev) rollout.DeviceView {
	for _, x := range v.Devices {
		if x.DeviceID == d.id {
			return x
		}
	}
	return rollout.DeviceView{}
}

func ring(v *rollout.View, r int) rollout.RingView {
	for _, x := range v.Rings {
		if x.Ring == r {
			return x
		}
	}
	return rollout.RingView{}
}

// t140 builds T140's ring: 10 canaries (threshold 1) and 2 devices for ring 1; device 0 has a finished wua.install
// with install outcome failed and a HEALTH sample that has expired; device 1 has nothing to do (all_security, N196);
// devices 2–8 installed; device 9 is pending (its job queued, no RESULT). Then the ring's wait ends.
func t140(t *testing.T) (*env, string) {
	e := newEnv(t, 12, 10)
	pol := rollout.Policy{WaitS: []int64{600, 600}, RequiredServices: []string{"mmp-agent"}}
	id := e.create(map[string]any{"all_security": true}, pol, "batch")
	v := e.eval(id)
	if r := ring(v, 0); r.State != "awaiting_approval" || r.Size != 10 || ring(v, 1).State != "planned" || r.BatchID == "" {
		t.Fatalf("ring 0 before approval: %+v %+v", r, ring(v, 1))
	}
	var n int
	e.f.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE origin = 'rollout' AND origin_ref = ?", "rollout:"+id+":ring:1").Scan(&n)
	if n != 0 {
		t.Fatal("ring 1's jobs created before ring 1 is due (D31)")
	}
	e.approve(id, 0)
	e.eval(id)
	d := e.devs
	e.health(d[0], map[string]bool{"mmp-agent": true}) // collected before the job: expires
	e.now += 30
	e.finish(id, d[0], outcome{counts: [4]int64{1, 1, 0, 0}})
	e.finish(id, d[1], outcome{})
	for _, x := range d[2:9] {
		e.finish(id, x, outcome{counts: [4]int64{2, 0, 0, 0}})
	}
	e.finish(id, d[9], outcome{queuedOnly: true})
	e.now += 30
	for _, x := range d[1:9] {
		e.healthy(x)
	}
	v = e.eval(id)
	bad := class(v, d[0])
	if bad.Class != rollout.Bad || len(bad.Reasons) < 2 || !strings.Contains(strings.Join(bad.Reasons, ";"), "install outcome failed") {
		t.Fatalf("device 0: %+v", bad)
	}
	if c := class(v, d[1]); c.Class != rollout.Passed {
		t.Fatalf("nothing to do with all_security (N196): %+v", c)
	}
	if r := ring(v, 0); v.State != rollout.Active || r.Bad != 1 || r.Passed != 8 || r.Pending != 1 || r.Threshold != 1 {
		t.Fatalf("before the end of the wait: %s %+v", v.State, r)
	}
	// End of the wait: fresh HEALTH for the passed devices (R174); device 9 still pending.
	e.now += 600
	for _, x := range d[1:9] {
		e.health(x, map[string]bool{"mmp-agent": true})
	}
	v = e.eval(id)
	if r := ring(v, 0); v.State != rollout.Active || r.State != "active" || !r.EndEvaluated || r.Bad != 1 || r.Pending != 1 {
		t.Fatalf("pending variant: %s %+v", v.State, r)
	}
	e.f.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE origin = 'rollout' AND origin_ref = ?", "rollout:"+id+":ring:1").Scan(&n)
	if n != 0 {
		t.Fatal("ring 1's jobs created while a device is pending (R232)")
	}
	return e, id
}

// TestT140 is LLD Server 13.18 T140 (R231, R232, R234, R237) with N196's all_security case.
func TestT140(t *testing.T) {
	t.Run("pending device passes", func(t *testing.T) {
		e, id := t140(t)
		d := e.devs[9]
		e.now += 60
		e.finish(id, d, outcome{counts: [4]int64{1, 0, 0, 0}})
		e.now += 60
		e.healthy(d)
		v := e.eval(id)
		if r := ring(v, 0); v.State != rollout.Active || r.State != "passed" || r.Bad != 1 || v.CurrentRing != 1 || ring(v, 1).State != "awaiting_approval" {
			t.Fatalf("ring passed with 1 bad device: %s %+v %+v", v.State, r, ring(v, 1))
		}
		if c := class(v, e.devs[0]); c.Class != rollout.Bad || len(c.Reasons) < 2 {
			t.Fatalf("bad device listed with its reasons: %+v", c)
		}
	})
	t.Run("pending device lost", func(t *testing.T) {
		e, id := t140(t)
		job, _ := e.job(id, e.devs[9])
		var notAfter, timeout int64
		e.f.DB.QueryRow("SELECT not_after, timeout_s FROM jobs WHERE job_id = ?", job).Scan(&notAfter, &timeout)
		if n, err := jobs.Sweep(e.ctx, e.f.DB, notAfter+300+timeout+3601); err != nil || n < 1 { // tolerance 300 (devtrust)
			t.Fatalf("sweep: %d %v", n, err)
		}
		e.now = notAfter + 300 + timeout + 3601
		v := e.eval(id)
		if r := ring(v, 0); v.State != rollout.Stopped || r.State != "stopped" || r.Bad != 2 {
			t.Fatalf("second bad device stops the rollout: %s %+v", v.State, r)
		}
		var alerts int
		e.f.DB.QueryRow("SELECT COUNT(*) FROM alerts WHERE kind = 'rollout_stopped' AND object_ref LIKE ?", "rollout:"+id+"%").Scan(&alerts)
		if alerts != 1 {
			t.Fatal("rollout_stopped alert")
		}
		// A final RESULT after lost is stored but changes nothing (R237).
		e.finish(id, e.devs[9], outcome{counts: [4]int64{1, 0, 0, 0}})
		v = e.eval(id)
		if c := class(v, e.devs[9]); c.Class != rollout.Bad || c.JobState != "lost" || v.State != rollout.Stopped {
			t.Fatalf("late RESULT: %+v %s", c, v.State)
		}
		// Resume overrides the stop for this ring (admin decision); abort ends it and cancels undelivered jobs. The clock
		// goes back to within the fixture job key's validity for ring 1's jobs.
		e.now = time.Now().Unix() + 3600
		if err := e.eng.Resume(e.ctx, id, "test"); err != nil {
			t.Fatal(err)
		}
		v = e.eval(id)
		if v.State != rollout.Active || ring(v, 0).State != "passed" || ring(v, 1).State != "awaiting_approval" {
			t.Fatalf("resumed: %s %+v %+v", v.State, ring(v, 0), ring(v, 1))
		}
		if err := e.eng.Abort(e.ctx, id, "test"); err != nil {
			t.Fatal(err)
		}
		var cancelled int
		e.f.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE origin_ref = ? AND state = 'cancelled'", "rollout:"+id+":ring:1").Scan(&cancelled)
		if v = e.eval(id); v.State != rollout.Aborted || cancelled != 2 {
			t.Fatalf("aborted: %s, %d cancelled", v.State, cancelled)
		}
		if err := e.eng.Resume(e.ctx, id, "test"); err == nil {
			t.Fatal("resume after abort")
		}
	})
}

// TestGate covers the reboot proof (R130, R153 C3, T5), the explicit-KB nothing_to_do case (N196) and the second
// evaluation at the end of the wait (R174, T107).
func TestGate(t *testing.T) {
	e := newEnv(t, 7, 6)
	pol := rollout.Policy{WaitS: []int64{1200, 600}, CheckinTimeoutS: 900, StopPercent: 100, RequiredServices: []string{"mmp-agent"}}
	id := e.create(map[string]any{"kbs": []any{"KB5070001"}}, pol, "batch")
	e.approve(id, 0)
	e.eval(id)
	d := e.devs
	e.now += 20
	e.finish(id, d[0], outcome{counts: [4]int64{1, 0, 0, 0}, reboot: true, rebootBefore: true}) // C3
	e.finish(id, d[1], outcome{counts: [4]int64{1, 0, 0, 0}, reboot: true})                     // T5: never reboots
	e.finish(id, d[2], outcome{counts: [4]int64{0, 0, 0, 1}, reboot: true})                     // staged by the OS (R229), reboots
	e.finish(id, d[3], outcome{})                                                               // nothing to do, KB installed (N196)
	e.finish(id, d[4], outcome{})                                                               // nothing to do, KB not installed
	e.finish(id, d[5], outcome{counts: [4]int64{1, 0, 0, 0}})                                   // T107 third device
	e.now += 20
	e.healthy(d[0])
	e.status(d[1]) // same boot, higher seq: not proof (R130)
	e.healthy(d[1])
	e.healthy(d[4])
	e.healthy(d[5])
	v := e.eval(id)
	for i, want := range []string{rollout.Passed, rollout.Pending, rollout.Pending, rollout.Pending, rollout.Pending, rollout.Passed} {
		if c := class(v, d[i]); c.Class != want {
			t.Fatalf("device %d: %+v, want %s", i, c, want)
		}
	}
	if c := class(v, d[1]); !strings.Contains(strings.Join(c.Reasons, ";"), "no STATUS with a new boot") {
		t.Fatalf("T5 reason: %+v", c)
	}
	e.now += 60
	e.reboot(d[2])
	e.status(d[2])
	e.healthy(d[2])
	e.inventory(d[3], "KB5070001")
	e.health(d[3], map[string]bool{"mmp-agent": true})
	v = e.eval(id)
	if class(v, d[2]).Class != rollout.Passed || class(v, d[3]).Class != rollout.Passed {
		t.Fatalf("reboot proof / KB in inventory: %+v %+v", class(v, d[2]), class(v, d[3]))
	}
	if c := class(v, d[4]); c.Class != rollout.Pending || !strings.Contains(strings.Join(c.Reasons, ";"), "not in the INVENTORY") {
		t.Fatalf("KB not installed: %+v", c)
	}
	// Deadline (finish + 900 s): T5's device and the missing KB are bad.
	e.now += 900
	v = e.eval(id)
	if class(v, d[1]).Class != rollout.Bad || class(v, d[4]).Class != rollout.Bad {
		t.Fatalf("deadline: %+v %+v", class(v, d[1]), class(v, d[4]))
	}
	// End of the wait (R174, T107): d0 sent nothing since (stale), d2's service stopped, d5 rebooted again with fresh
	// HEALTH and INVENTORY, d3 fresh.
	e.now += 300
	e.health(d[2], map[string]bool{"mmp-agent": false})
	e.reboot(d[5])
	e.healthy(d[5])
	e.health(d[3], map[string]bool{"mmp-agent": true})
	v = e.eval(id)
	for i, want := range []string{rollout.Bad, rollout.Bad, rollout.Bad, rollout.Passed, rollout.Bad, rollout.Passed} {
		if c := class(v, d[i]); c.Class != want || !c.Final {
			t.Fatalf("end of wait, device %d: %+v, want %s", i, c, want)
		}
	}
	if !strings.Contains(strings.Join(class(v, d[2]).Reasons, ";"), "required service not running") {
		t.Fatalf("service reason: %+v", class(v, d[2]))
	}
	// stop_percent 100: threshold 6, 4 bad: the ring passes and ring 1 is created.
	if r := ring(v, 0); r.State != "passed" || ring(v, 1).State != "awaiting_approval" {
		t.Fatalf("ring 0 %+v ring 1 %+v", r, ring(v, 1))
	}
}

// TestPauseNoneComplete: authorization none (no approval needed: the read-only uptime task), pause holds the next
// ring, resume continues, and the rollout completes after its last ring.
func TestPauseNoneComplete(t *testing.T) {
	e := newEnv(t, 0, 0)
	for i := range 3 {
		id, priv := e.f.AddDevice(t, fmt.Sprintf("lx%d", i), "ubuntu")
		e.devs = append(e.devs, &dev{id: id, priv: priv, boot: payload.Boot{ID: fmt.Sprintf("lx-%d", i), Time: e.now - 3600}})
	}
	rid, err := e.eng.Create(e.ctx, rollout.CreateRequest{Name: "uptime", TaskDigest: e.f.Tasks["lab.uptime"], DeviceIDs: e.ids(),
		Policy: rollout.Policy{WaitS: []int64{60, 60}}, Auth: "none", CreatedBy: "test"})
	if err != nil {
		t.Fatal(err)
	}
	script := func(d *dev) {
		e.deliver(rid, d)
		job, digest := e.job(rid, d)
		r := payload.Result{JobID: job, RunID: ids.NewUUIDv7(), DeviceID: d.id, TaskDigest: e.f.Tasks["lab.uptime"], JobDigest: digest,
			Boot: d.boot, StartedBoot: &d.boot, State: "finished", ExitCode: ptr(int64(0)), RebootRequired: ptr(false),
			StartedAt: ptr(e.now - 1), FinishedAt: ptr(e.now), Stdout: "up\n", Structured: map[string]any{"summary": "ok"}}
		if resp, err := e.in.Results(e.ctx, d.id, []json.RawMessage{e.f.SignAs(t, d.priv, "RESULT", r)}); err != nil || len(resp.Acked) != 1 {
			t.Fatalf("%v %+v", err, resp)
		}
		e.now += 5
		e.healthy(d)
	}
	v := e.eval(rid)
	r0 := v.Devices[0]
	if ring(v, 0).State != "active" || r0.JobState != "ready" {
		t.Fatalf("ring 0 without approval: %+v %+v", ring(v, 0), r0)
	}
	byID := map[string]*dev{}
	for _, d := range e.devs {
		byID[d.id] = d
	}
	next := func(r int) *dev {
		for _, x := range v.Devices {
			if x.Ring == r {
				return byID[x.DeviceID]
			}
		}
		t.Fatalf("no device in ring %d", r)
		return nil
	}
	script(next(0))
	if err := e.eng.Pause(e.ctx, rid, "test"); err != nil {
		t.Fatal(err)
	}
	e.now += 120
	e.healthy(next(0))
	if v = e.eval(rid); v.State != rollout.Paused || ring(v, 0).State != "passed" || ring(v, 1).State != "planned" {
		t.Fatalf("paused: %s %+v %+v", v.State, ring(v, 0), ring(v, 1))
	}
	if err := e.eng.Resume(e.ctx, rid, "test"); err != nil {
		t.Fatal(err)
	}
	if v = e.eval(rid); v.CurrentRing != 1 || ring(v, 1).State != "active" {
		t.Fatalf("resumed: %+v", ring(v, 1))
	}
	script(next(1))
	e.now += 120
	e.healthy(next(1))
	v = e.eval(rid)
	script(next(2))
	if v = e.eval(rid); v.State != rollout.Completed {
		t.Fatalf("completed: %s %+v", v.State, v.Rings)
	}
}

func TestList(t *testing.T) {
	e := newEnv(t, 2, 0)
	id := e.create(map[string]any{"all_security": true}, rollout.Policy{}, "batch")
	l, err := rollout.List(e.ctx, e.f.DB)
	if err != nil || len(l) != 1 || l[0].ID != id || l[0].Devices != 2 || len(l[0].CreatedAt) != 20 {
		t.Fatalf("%v %+v", err, l)
	}
}

// TestBootTimeJitter: lab, WIN11-HOST, 23 Nov: W32time stepped the clock back 1.09 s after the job; the device's boot
// time moved from …879 to …878 with the same boot ID. The same boot ID is the same boot: the device passes, also at
// the end of the wait.
func TestBootTimeJitter(t *testing.T) {
	e := newEnv(t, 2, 1)
	id := e.create(map[string]any{"all_security": true}, rollout.Policy{WaitS: []int64{600, 600}}, "batch")
	e.approve(id, 0)
	e.eval(id)
	d := e.devs[0]
	e.now += 20
	e.finish(id, d, outcome{counts: [4]int64{1, 0, 0, 0}})
	e.now += 20
	d.boot.Time--
	e.healthy(d)
	if c := class(e.eval(id), d); c.Class != rollout.Passed {
		t.Fatalf("after the clock step: %+v", c)
	}
	e.now += 600
	e.health(d, map[string]bool{"mmp-agent": true})
	v := e.eval(id)
	if c := class(v, d); c.Class != rollout.Passed || !c.Final || ring(v, 0).State != "passed" {
		t.Fatalf("end of the wait: %+v %+v", c, ring(v, 0))
	}
}

// rebootResult answers a system.reboot job as the executor does after the restart (Client 8.8, Common 5.14): the
// finished RESULT signed in the new boot with boot_before and boot_after; or failed not_rebooted.
func (e *env) rebootResult(id string, d *dev, rebooted bool) {
	e.t.Helper()
	e.deliver(id, d)
	job, digest := e.job(id, d)
	e.rebootJobResult(d, job, digest, rebooted)
}

// rebootJobResult sends a system.reboot job's final RESULT: finished in a new boot, or failed not_rebooted with its
// reason (N224).
func (e *env) rebootJobResult(d *dev, job, digest string, rebooted bool) {
	e.t.Helper()
	before := d.boot
	r := payload.Result{JobID: job, RunID: ids.NewUUIDv7(), DeviceID: d.id, TaskDigest: e.f.Tasks["lab.reboot"], JobDigest: digest,
		StartedBoot: &before, StartedAt: ptr(e.now - 400), FinishedAt: ptr(e.now), ExitCode: ptr(int64(0))}
	if rebooted {
		e.reboot(d)
		r.Boot, r.State, r.RebootRequired = d.boot, "finished", ptr(false)
		r.Structured = map[string]any{"boot_before": map[string]any{"id": before.ID, "time": before.Time},
			"boot_after": map[string]any{"id": d.boot.ID, "time": d.boot.Time}, "requested_at": e.now - 400,
			"post_reboot_services": []any{map[string]any{"name": "mmp-agent", "active": true}}}
	} else {
		r.Boot, r.State, r.ExitCode, r.Stderr = before, "failed", ptr(int64(1)), "not_rebooted"
		r.Structured = map[string]any{"boot_before": map[string]any{"id": before.ID, "time": before.Time}, "requested_at": e.now - 400,
			"reason": "not_rebooted"}
	}
	resp, err := e.in.Results(e.ctx, d.id, []json.RawMessage{e.f.SignAs(e.t, d.priv, "RESULT", r)})
	if err != nil || len(resp.Acked) != 1 {
		e.t.Fatalf("results: %v %+v", err, resp)
	}
}

// TestRebootGate: system.reboot's own proof (9.2, R143): boot_before ≠ boot_after, RESULT.boot = boot_after and a
// STATUS in that boot, then fresh HEALTH and INVENTORY; without the STATUS the device is pending until its deadline,
// then bad; not_rebooted is bad.
func TestRebootGate(t *testing.T) {
	e := newEnv(t, 4, 3)
	id, err := e.eng.Create(e.ctx, rollout.CreateRequest{Name: "reboot", TaskDigest: e.f.Tasks["lab.reboot"], DeviceIDs: e.ids(),
		Policy: rollout.Policy{WaitS: []int64{600, 600}, CheckinTimeoutS: 900, StopPercent: 100}, Auth: "batch", CreatedBy: "test"})
	if err != nil {
		t.Fatal(err)
	}
	e.eval(id)
	e.approve(id, 0)
	e.eval(id)
	d := e.devs
	e.now += 400
	e.rebootResult(id, d[0], true)
	e.rebootResult(id, d[1], true)
	e.rebootResult(id, d[2], false)
	e.now += 30
	e.healthy(d[0])
	e.healthy(d[1])
	v := e.eval(id)
	if c := class(v, d[0]); c.Class != rollout.Pending || !strings.Contains(strings.Join(c.Reasons, ";"), "no STATUS in the new boot") {
		t.Fatalf("before the STATUS: %+v", c)
	}
	e.status(d[0])
	e.now += 5
	e.healthy(d[0])
	v = e.eval(id)
	if c := class(v, d[0]); c.Class != rollout.Passed {
		t.Fatalf("rebooted with STATUS: %+v", c)
	}
	if c := class(v, d[2]); c.Class != rollout.Bad || c.JobState != "failed" {
		t.Fatalf("not rebooted: %+v", c)
	}
	e.now += 900
	e.health(d[0], map[string]bool{"mmp-agent": true})
	if c := class(e.eval(id), d[1]); c.Class != rollout.Bad {
		t.Fatalf("no STATUS by the deadline: %+v", c)
	}
}

// TestRebootAfterInstall (N222): one batch per ring holds each device's wua.install and its held system.reboot job
// under one root; after the install the engine releases the reboot (outcome ok), skips it (nothing_to_do) or cancels
// it (install failed); a released reboot's proof is the gate's; a failed reboot is bad and raises reboot_failed (N224).
func TestRebootAfterInstall(t *testing.T) {
	e := newEnv(t, 4, 4)
	pol := rollout.Policy{WaitS: []int64{600, 600}, CheckinTimeoutS: 900, StopPercent: 100, Reboot: rollout.RebootAfterInstall,
		RebootTask: e.f.Tasks["lab.reboot"]}
	for _, c := range []struct {
		auth string
		pol  rollout.Policy
	}{
		{"none", pol},
		{"batch", func() rollout.Policy { p := pol; p.RebootTask = e.f.Tasks["lab.wua.install"]; return p }()},
		{"batch", func() rollout.Policy { p := pol; p.RebootTask = ""; return p }()},
	} {
		if _, err := e.eng.Create(e.ctx, rollout.CreateRequest{Name: "x", TaskDigest: e.f.Tasks["lab.wua.install"], DeviceIDs: e.ids(),
			Params: map[string]any{"all_security": true}, Policy: c.pol, Auth: c.auth, CreatedBy: "test"}); err == nil {
			t.Fatalf("created with %s %+v", c.auth, c.pol)
		}
	}
	id := e.create(map[string]any{"all_security": true}, pol, "batch")
	v := e.eval(id)
	var count, held int
	e.f.DB.QueryRow("SELECT count FROM batches WHERE batch_id = ?", ring(v, 0).BatchID).Scan(&count)
	e.f.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE batch_id = ? AND task_digest = ? AND held_for_job IS NOT NULL", ring(v, 0).BatchID,
		e.f.Tasks["lab.reboot"]).Scan(&held)
	if count != 8 || held != 0 { // N234: no server-side hold; the order is the reboot job's signed after_job (N232)
		var b strings.Builder
		v.Text(&b)
		t.Fatalf("batch of %d jobs, %d held reboots\n%s", count, held, b.String())
	}
	d := e.devs
	for _, x := range d {
		c := class(v, x)
		if c.RebootJobID == "" || c.RebootNote != "runs after the install (after_job)" {
			t.Fatalf("before the install: %+v", c)
		}
		var renv []byte
		var instDigest string
		e.f.DB.QueryRow("SELECT envelope FROM jobs WHERE job_id = ?", c.RebootJobID).Scan(&renv)
		e.f.DB.QueryRow("SELECT digest FROM jobs WHERE job_id = ?", c.JobID).Scan(&instDigest)
		var rj payload.Job
		if err := db.PayloadOf(renv, &rj); err != nil || rj.AfterJob == nil || rj.AfterJob.JobID != c.JobID || rj.AfterJob.JobDigest != instDigest {
			t.Fatalf("reboot job after_job: %+v %v", rj.AfterJob, err)
		}
	}
	e.approve(id, 0)
	e.eval(id)
	e.now += 30
	e.finish(id, d[0], outcome{counts: [4]int64{1, 0, 0, 0}})
	e.finish(id, d[1], outcome{}) // nothing to do
	e.finish(id, d[2], outcome{counts: [4]int64{0, 1, 0, 0}})
	e.finish(id, d[3], outcome{counts: [4]int64{2, 0, 0, 0}, reboot: true})
	e.now += 30
	e.healthy(d[1])
	v = e.eval(id)
	rebootJob := func(x *dev) (string, string, string, sql.NullString) {
		var job, digest, state string
		var heldFor sql.NullString
		e.f.DB.QueryRow("SELECT j.job_id, j.digest, j.state, j.held_for_job FROM rollout_devices r JOIN jobs j ON j.job_id = r.reboot_job_id WHERE r.rollout_id = ? AND r.device_id = ?",
			id, x.id).Scan(&job, &digest, &state, &heldFor)
		return job, digest, state, heldFor
	}
	for i, want := range []struct{ note, state, class string }{
		{"released", "ready", rollout.Pending}, {"skipped: nothing_to_do", "cancelled", rollout.Passed},
		{"cancelled: install outcome failed", "cancelled", rollout.Bad}, {"released", "ready", rollout.Pending},
	} {
		c := class(v, d[i])
		_, _, state, heldFor := rebootJob(d[i])
		if c.RebootNote != want.note || state != want.state || heldFor.Valid || c.Class != want.class {
			t.Fatalf("device %d after the install: %+v, reboot job %s held %v", i, c, state, heldFor)
		}
	}
	if c := class(v, d[0]); !strings.Contains(strings.Join(c.Reasons, ";"), "reboot job ready") {
		t.Fatalf("waiting for the reboot: %+v", c)
	}
	// N232: a reboot job already delivered when its install had nothing to do is refused by the executor (E_AFTER_JOB);
	// the device still passes on the install's gate.
	if j, _, _, _ := rebootJob(d[1]); j != "" {
		e.f.DB.Exec("UPDATE jobs SET state = 'refused', refusal_code = 'E_AFTER_JOB' WHERE job_id = ?", j)
	}
	if c := class(e.eval(id), d[1]); c.Class != rollout.Passed {
		t.Fatalf("nothing_to_do, reboot refused E_AFTER_JOB: %+v", c)
	}
	// d0 reboots; d3's reboot fails.
	e.now += 400
	job, digest, _, _ := rebootJob(d[0])
	db.Tx(e.ctx, e.f.DB, func(tx *sql.Tx) error { return jobs.MarkDelivered(e.ctx, tx, []string{job}, e.now) })
	e.rebootJobResult(d[0], job, digest, true)
	job, digest, _, _ = rebootJob(d[3])
	e.rebootJobResult(d[3], job, digest, false)
	e.now += 30
	v = e.eval(id)
	if c := class(v, d[0]); c.Class != rollout.Pending || !strings.Contains(strings.Join(c.Reasons, ";"), "no STATUS in the new boot") {
		t.Fatalf("rebooted, no STATUS yet: %+v", c)
	}
	e.status(d[0])
	e.healthy(d[0])
	v = e.eval(id)
	if c := class(v, d[0]); c.Class != rollout.Passed || c.RebootJobState != "finished" {
		t.Fatalf("rebooted after the install: %+v", c)
	}
	if c := class(v, d[3]); c.Class != rollout.Bad || !strings.Contains(strings.Join(c.Reasons, ";"), "reboot job failed") {
		t.Fatalf("reboot failed: %+v", c)
	}
	var alerts int
	e.f.DB.QueryRow("SELECT COUNT(*) FROM alerts WHERE kind = 'reboot_failed' AND device_id = ? AND severity = 'warning'", d[3].id).Scan(&alerts)
	if alerts != 1 {
		t.Fatalf("reboot_failed alerts: %d", alerts)
	}
	var b strings.Builder
	v.Text(&b)
	if !strings.Contains(b.String(), "REBOOT JOB") || !strings.Contains(b.String(), "skipped: nothing_to_do") {
		t.Fatalf("view:\n%s", b.String())
	}
}

// TestRebootOutstanding (N233): after a successful install the reboot job expired without running: the devices are
// reboot_outstanding (pending for the ring, one alert each); one passes on an admin's fresh reboot (mmp-admin
// rollout reboot), the other has no proof by the evidence deadline and is bad.
func TestRebootOutstanding(t *testing.T) {
	e := newEnv(t, 2, 2)
	pol := rollout.Policy{WaitS: []int64{600, 600}, CheckinTimeoutS: 900, StopPercent: 100, Reboot: rollout.RebootAfterInstall,
		RebootTask: e.f.Tasks["lab.reboot"]}
	id := e.create(map[string]any{"all_security": true}, pol, "batch")
	e.approve(id, 0)
	e.eval(id)
	d := e.devs
	e.now += 30
	e.finish(id, d[0], outcome{counts: [4]int64{1, 0, 0, 0}})
	e.finish(id, d[1], outcome{counts: [4]int64{1, 0, 0, 0}})
	e.eval(id) // released
	if _, err := e.f.DB.Exec(`UPDATE jobs SET state = 'expired' WHERE job_id IN (SELECT reboot_job_id FROM rollout_devices WHERE rollout_id = ?)`, id); err != nil {
		t.Fatal(err)
	}
	e.now += 30
	e.eval(id)
	v := e.eval(id)
	for _, x := range d {
		c := class(v, x)
		var alerts int
		e.f.DB.QueryRow("SELECT COUNT(*) FROM alerts WHERE kind = 'reboot_outstanding' AND device_id = ? AND severity = 'warning'", x.id).Scan(&alerts)
		if c.Class != rollout.RebootOutstanding || c.Final || alerts != 1 || !strings.HasPrefix(c.RebootNote, "outstanding: reboot job expired") {
			t.Fatalf("outstanding: %+v, %d alerts", c, alerts)
		}
	}
	if r := ring(v, 0); r.State != "active" || r.Pending != 2 || r.Bad != 0 {
		t.Fatalf("ring with outstanding devices: %+v", r)
	}
	var b strings.Builder
	v.Text(&b)
	if !strings.Contains(b.String(), "reboot_outstanding") {
		t.Fatalf("view:\n%s", b.String())
	}
	// d0: the admin sends a fresh reboot; approved, it runs, the device comes back in a new boot and passes.
	if _, _, err := e.eng.Reboot(e.ctx, id, d[1].id+"x", "admin:test"); err == nil {
		t.Fatal("reboot for a device outside the rollout")
	}
	job, state, err := e.eng.Reboot(e.ctx, id, d[0].id, "admin:test")
	if err != nil || state != "awaiting_approval" && state != "ready" { // approval as the fixture's classes need
		t.Fatalf("admin reboot: %s %v", state, err)
	}
	if _, _, err := e.eng.Reboot(e.ctx, id, d[0].id, "admin:test"); err == nil {
		t.Fatal("a second admin reboot while the first is open")
	}
	v = e.eval(id)
	if c := class(v, d[0]); c.Class != rollout.RebootOutstanding || c.RebootJobID != job || !strings.Contains(strings.Join(c.Reasons, ";"), "reboot job "+state) {
		t.Fatalf("admin reboot not run yet: %+v", c)
	}
	var digest string
	e.f.DB.QueryRow("SELECT digest FROM jobs WHERE job_id = ?", job).Scan(&digest)
	e.f.DB.Exec("UPDATE jobs SET state = 'ready' WHERE job_id = ?", job)
	db.Tx(e.ctx, e.f.DB, func(tx *sql.Tx) error { return jobs.MarkDelivered(e.ctx, tx, []string{job}, e.now) })
	e.now += 400
	e.rebootJobResult(d[0], job, digest, true)
	e.status(d[0])
	e.healthy(d[0])
	v = e.eval(id)
	if c := class(v, d[0]); c.Class != rollout.Passed {
		t.Fatalf("passed on the admin's reboot: %+v", c)
	}
	// d1: no proof by the deadline (the install's finish + 900 s).
	e.now += 600
	v = e.eval(id)
	if c := class(v, d[1]); c.Class != rollout.Bad || !strings.Contains(strings.Join(c.Reasons, ";"), "no gate evidence by the deadline") {
		t.Fatalf("outstanding past the deadline: %+v", c)
	}
	if _, _, err := e.eng.Reboot(e.ctx, id, d[1].id, "admin:test"); err == nil {
		t.Fatal("admin reboot for a bad device")
	}
}
