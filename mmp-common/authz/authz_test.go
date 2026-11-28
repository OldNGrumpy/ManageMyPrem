// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package authz

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"mmp/common/devtrust"
	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/common/refusal"
	"mmp/common/risk"
)

const (
	inst   = "01928f3e-0000-7000-8000-0000000000aa"
	device = "01928f3e-0000-7000-8000-0000000000d1"
	now    = int64(1_800_000_000)
)

type fixture struct {
	keys    *devtrust.Keys
	jobKey  ed25519.PrivateKey
	pol     *payload.Policy
	tasks   map[string]TaskEntry
	journal map[string]JournalEntry
	st      State
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	k, _ := devtrust.New(inst, "mmp.example.test")
	_, jk, _ := ed25519.GenerateKey(rand.Reader)
	pub := jk.Public().(ed25519.PublicKey)
	pol, err := k.PolicyPayload(devtrust.PolicyOpts{Version: 3, CreatedAt: now - 1000,
		JobKeys: []payload.JobKey{{KeyID: ids.Ed25519KeyID(pub), Alg: "ed25519", Pub: envelope.B64.EncodeToString(pub), NotBefore: now - 100000, NotAfter: now + 100000}}})
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{keys: k, jobKey: jk, pol: pol, tasks: map[string]TaskEntry{}, journal: map[string]JournalEntry{}}
	f.st = State{InstallationID: inst, DeviceID: device, OSFamily: "ubuntu", OSVersion: "24.04", Classes: []string{"lab"},
		Policy: pol, Baseline: &payload.Baseline{BaselineVersion: 1, Classes: map[string]payload.ClassBaseline{"lab": devtrust.DefaultClass()}},
		Task:        func(d string) (TaskEntry, bool) { e, ok := f.tasks[d]; return e, ok },
		Journal:     func(id string) (JournalEntry, bool) { e, ok := f.journal[id]; return e, ok },
		RiskHistory: func(string) risk.Level { return "" },
		CanRun:      func(*payload.Task) (refusal.Code, error) { return refusal.OK, nil },
	}
	return f
}

func script(edit func(*payload.Task)) payload.Task {
	pat, ml, mi := "[a-z]+", int64(8), int64(3)
	def := "abc"
	t := payload.Task{TaskID: "lab.echo", Version: "1.0.0", Name: "Echo", OS: []payload.TaskOS{{Family: "ubuntu", MinVersion: "22.04"}},
		Kind: "script", Interpreter: "bash", Body: "echo hi\n", RunAs: "unprivileged", Risk: "read-only", Reboot: "never",
		Network: "none", TimeoutS: 60, Output: payload.TaskOutput{Format: "text"},
		Params: map[string]payload.ParamSpec{
			"name":  {Type: "string", Pattern: &pat, MaxLen: &ml, Default: def},
			"count": {Type: "int", Min: ptr(int64(1)), Max: ptr(int64(5))},
			"tags":  {Type: "string_list", MaxItems: &mi, Items: &payload.ItemsSpec{Type: "string", MaxLen: 4}},
		}}
	if edit != nil {
		edit(&t)
	}
	return t
}

func ptr[T any](v T) *T { return &v }

func (f *fixture) addTask(t *testing.T, tk payload.Task, active bool, signers ...ed25519.PrivateKey) string {
	t.Helper()
	if signers == nil {
		signers = []ed25519.PrivateKey{f.keys.CatalogKey()}
	}
	env, err := devtrust.Sign("TASK", inst, tk, signers...)
	if err != nil {
		t.Fatal(err)
	}
	d, _ := devtrust.Digest(env)
	f.tasks[d] = TaskEntry{Envelope: env, Active: active}
	return d
}

func (f *fixture) job(t *testing.T, taskDigest string, edit func(*payload.Job), signer ed25519.PrivateKey) ([]byte, payload.Job) {
	t.Helper()
	j := payload.Job{JobID: ids.NewUUIDv7(), DeviceID: device, TaskDigest: taskDigest, Params: map[string]any{"count": 2},
		IssuedAt: now - 10, NotBefore: now - 10, NotAfter: now + 3600, PolicyVersion: 3, Authorization: payload.Authorization{Mode: "none"}}
	if edit != nil {
		edit(&j)
	}
	if signer == nil {
		signer = f.jobKey
	}
	env, err := devtrust.Sign("JOB", inst, j, signer)
	if err != nil {
		t.Fatal(err)
	}
	return env, j
}

func TestHappyPath(t *testing.T) {
	f := newFixture(t)
	td := f.addTask(t, script(nil), true)
	env, j := f.job(t, td, nil, nil)
	d, code, err := AuthorizeJob(Intake, env, Auth{}, f.st, now)
	if code != refusal.OK {
		t.Fatal(code, err)
	}
	if d.Risk != risk.ReadOnly || d.Need != "none" || d.Params["name"] != "abc" || d.Params["count"] != int64(2) {
		t.Fatalf("decision %+v", d)
	}
	if _, has := d.Params["tags"]; has {
		t.Fatal("optional parameter without default was filled in")
	}
	// Start needs the queued journal row with the same digest.
	if _, code, _ := AuthorizeJob(Start, env, Auth{}, f.st, now); code != refusal.Replay {
		t.Fatalf("start without journal row: %s", code)
	}
	f.journal[j.JobID] = JournalEntry{Digest: d.JobDigest, State: "queued"}
	if _, code, err := AuthorizeJob(Start, env, Auth{}, f.st, now); code != refusal.OK {
		t.Fatal(code, err)
	}
	// Intake of a known job_id is a replay (a re-delivery never reaches the pipeline, LLD Client 5.3).
	if _, code, _ := AuthorizeJob(Intake, env, Auth{}, f.st, now); code != refusal.Replay {
		t.Fatalf("intake of a journaled job: %s", code)
	}
}

func TestRefusals(t *testing.T) {
	f := newFixture(t)
	td := f.addTask(t, script(nil), true)
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	inactive := f.addTask(t, script(func(tk *payload.Task) { tk.Version = "1.0.1" }), false)
	otherOS := f.addTask(t, script(func(tk *payload.Task) {
		tk.Version = "1.0.2"
		tk.OS = []payload.TaskOS{{Family: "rhel", MinVersion: "9"}}
	}), true)
	newerOS := f.addTask(t, script(func(tk *payload.Task) { tk.Version = "1.0.3"; tk.OS[0].MinVersion = "26.04" }), true)
	byStranger := f.addTask(t, script(func(tk *payload.Task) { tk.Version = "1.0.4" }), true, stranger)
	priv := f.addTask(t, script(func(tk *payload.Task) { tk.Version = "1.0.5"; tk.RunAs = "system"; tk.Risk = "privileged" }), true)
	expired := f.addTask(t, script(func(tk *payload.Task) { tk.Version = "1.0.6"; tk.ExpiresAt = ptr(now - 1) }), true)

	cases := []struct {
		name  string
		task  string
		edit  func(*payload.Job)
		key   ed25519.PrivateKey
		st    func(*State)
		phase Phase
		want  refusal.Code
	}{
		{"other device", td, func(j *payload.Job) { j.DeviceID = "01928f3e-0000-7000-8000-0000000000d2" }, nil, nil, Intake, refusal.Device},
		{"no device record yet", td, nil, nil, func(s *State) { s.DeviceID = "" }, Intake, refusal.Device},
		{"signed by a stranger (T1 forged job)", td, nil, stranger, nil, Intake, refusal.SigJob},
		{"job key not valid at issued_at", td, func(j *payload.Job) { j.IssuedAt = now - 200000 }, nil, nil, Intake, refusal.SigJob},
		{"stale policy (T39)", td, func(j *payload.Job) { j.PolicyVersion = 1 }, nil, func(s *State) { p := *s.Policy; p.MinJobPolicyVersion = 2; s.Policy = &p }, Intake, refusal.StalePolicy},
		{"unknown task", "sha256:" + string(make([]byte, 0)) + "0000000000000000000000000000000000000000000000000000000000000000", nil, nil, nil, Intake, refusal.TaskUnknown},
		{"inactive task (T38)", inactive, nil, nil, nil, Intake, refusal.TaskUnknown},
		{"expired task", expired, nil, nil, nil, Intake, refusal.TaskExpired},
		{"other OS family", otherOS, nil, nil, nil, Intake, refusal.OS},
		{"OS too old", newerOS, nil, nil, nil, Intake, refusal.OS},
		{"task not signed by a catalog signer", byStranger, nil, nil, nil, Intake, refusal.CatalogSig},
		{"privileged job without approval (T1)", priv, nil, nil, nil, Intake, refusal.ApprovalMissing},
		{"approval mode (slice 4)", td, func(j *payload.Job) { j.Authorization.Mode = "approval" }, nil, nil, Intake, refusal.ApprovalMissing},
		{"standing mode, baseline disallows", td, func(j *payload.Job) { j.Authorization = payload.Authorization{Mode: "standing", StandingID: device} }, nil, nil, Intake, refusal.StandingDisallowed},
		{"window longer than max_validity_s", td, func(j *payload.Job) { j.NotAfter = j.NotBefore + 86401 }, nil, nil, Intake, refusal.Baseline},
		{"beyond max_advance_s", td, func(j *payload.Job) { j.NotBefore = now + 300000; j.NotAfter = now + 300100 }, nil, nil, Intake, refusal.Baseline},
		{"expired job", td, func(j *payload.Job) { j.NotBefore = now - 7200; j.IssuedAt = now - 7200; j.NotAfter = now - 400 }, nil, nil, Intake, refusal.Expired},
		{"clock rolled back (T16)", td, nil, nil, func(s *State) { s.TimeHighWater = now + 1000 }, Intake, refusal.Clock},
		{"issued in the future", td, func(j *payload.Job) { j.IssuedAt = now + 1000; j.NotBefore = now + 1000; j.NotAfter = now + 2000 }, nil, nil, Intake, refusal.Clock},
		{"unknown parameter", td, func(j *payload.Job) { j.Params = map[string]any{"nope": "x"} }, nil, nil, Intake, refusal.Params},
		{"pattern must match the whole value", td, func(j *payload.Job) { j.Params = map[string]any{"name": "abc1"} }, nil, nil, Intake, refusal.Params},
		{"int out of range", td, func(j *payload.Job) { j.Params = map[string]any{"count": 9} }, nil, nil, Intake, refusal.Params},
		{"list item too long", td, func(j *payload.Job) { j.Params = map[string]any{"tags": []string{"abcde"}} }, nil, nil, Intake, refusal.Params},
		{"isolation unavailable", td, nil, nil, func(s *State) {
			s.CanRun = func(*payload.Task) (refusal.Code, error) { return refusal.Isolation, nil }
		}, Intake, refusal.Isolation},
	}
	for _, c := range cases {
		st := f.st
		if c.st != nil {
			c.st(&st)
		}
		env, _ := f.job(t, c.task, c.edit, c.key)
		_, code, err := AuthorizeJob(c.phase, env, Auth{}, st, now)
		if code != c.want {
			t.Errorf("%s: got %s (%v), want %s", c.name, code, err, c.want)
		}
	}

	// Advance delivery: a future not_before passes intake within max_advance_s, but not start.
	env, j := f.job(t, td, func(j *payload.Job) { j.NotBefore = now + 7200; j.NotAfter = now + 9000 }, nil)
	d, code, err := AuthorizeJob(Intake, env, Auth{}, f.st, now)
	if code != refusal.OK {
		t.Fatalf("advance delivery: %s %v", code, err)
	}
	f.journal[j.JobID] = JournalEntry{Digest: d.JobDigest, State: "queued"}
	if _, code, _ := AuthorizeJob(Start, env, Auth{}, f.st, now); code != refusal.NotYet {
		t.Fatalf("start before not_before: %s", code)
	}
	// Domain separation (T11): a JOB's bytes presented as another type don't verify; a non-JOB is refused.
	pol, _ := devtrust.Sign("CATALOG", inst, payload.Catalog{Generation: 1, CreatedAt: 1, Active: []string{}}, f.jobKey)
	if _, code, _ := AuthorizeJob(Intake, pol, Auth{}, f.st, now); code != refusal.Envelope {
		t.Fatalf("CATALOG as job: %s", code)
	}
}

func TestReadOnlyRootScriptInvalid(t *testing.T) {
	f := newFixture(t)
	td := f.addTask(t, script(func(tk *payload.Task) { tk.RunAs = "system" }), true)
	env, _ := f.job(t, td, nil, nil)
	if _, code, _ := AuthorizeJob(Intake, env, Auth{}, f.st, now); code != refusal.TaskInvalid {
		t.Fatalf("read-only root script: %s", code)
	}
}

func TestChangeNeedsKnownClassAndWindows(t *testing.T) {
	f := newFixture(t)
	td := f.addTask(t, script(func(tk *payload.Task) { tk.Risk = "change" }), true)
	env, _ := f.job(t, td, nil, nil)
	if _, code, err := AuthorizeJob(Intake, env, Auth{}, f.st, now); code != refusal.OK {
		t.Fatalf("change script, no window enforcement, no approval required: %s %v", code, err)
	}
	st := f.st
	st.Classes = []string{"unknown"}
	if _, code, _ := AuthorizeJob(Intake, env, Auth{}, st, now); code != refusal.ApprovalMissing {
		t.Fatalf("change script on a device whose class is missing: %s", code)
	}
	cls := devtrust.DefaultClass()
	cls.EnforceWindows = true
	st = f.st
	st.Baseline = &payload.Baseline{Classes: map[string]payload.ClassBaseline{"lab": cls}}
	// Slice 9a: intake accepts; the window is checked at start (windows, below).
	if _, code, err := AuthorizeJob(Intake, env, Auth{}, st, now); code != refusal.OK {
		t.Fatalf("enforce_windows at intake: %s %v", code, err)
	}
}

// Slice 9a (D25, N205): step 6a at start.
func TestWindows(t *testing.T) {
	at := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC).Unix() // a Wednesday, 12:00 UTC
	cls := devtrust.DefaultClass()
	cls.EnforceWindows = true
	cls.MaintenanceWindows = append(cls.MaintenanceWindows, payload.Window{ID: "night", Days: []string{"wed"}, Start: "22:00", End: "23:00", TZ: "UTC"})
	cls.StartMarginS = map[string]int64{"script": 600}
	bl := &payload.Baseline{BaselineVersion: 1, Classes: map[string]payload.ClassBaseline{"lab": cls}}
	st := State{Baseline: bl, Classes: []string{"lab"}}
	task := &payload.Task{Kind: "script", Reboot: "never"}
	job := &payload.Job{NotBefore: at, NotAfter: at + 86400}
	set := func(ids ...string) *payload.Settings {
		return &payload.Settings{MaintenanceWindowIDs: ids, Collectors: map[string]int64{}, Buffer: payload.Buffer{MaxBytes: 1, MaxAgeS: 1}, LogFilterSet: "sha256:x"}
	}
	check := func(name string, st State, task *payload.Task, job *payload.Job, want refusal.Code) {
		t.Helper()
		if code, err := windows(st, task, job, at); code != want {
			t.Errorf("%s: %s (%v), want %s", name, code, err, want)
		}
	}
	check("no SETTINGS: waits", st, task, job, refusal.Window)
	st.Settings = set("always")
	check("inside the selected window", st, task, job, refusal.OK)
	st.Settings = set("night")
	check("selected window opens tonight: waits", st, task, job, refusal.Window)
	check("selected window opens after not_after", st, task, &payload.Job{NotBefore: at, NotAfter: at + 3600}, refusal.StartMargin)
	st.Settings = set("unknown")
	check("SETTINGS outside the baseline: waits", st, task, job, refusal.Window)
	st.Settings = set("always")
	r := &payload.Task{Kind: "builtin", Action: "system.reboot", Reboot: "always"}
	rc := cls
	rc.RebootWindows = []payload.Window{{ID: "r", Days: []string{"sun"}, Start: "01:00", End: "03:00", TZ: "UTC"}}
	st.Baseline = &payload.Baseline{Classes: map[string]payload.ClassBaseline{"lab": rc}}
	check("reboot task outside its reboot window: waits", st, r, job, refusal.Window)
	check("non-reboot task ignores the reboot window", st, task, job, refusal.OK)
}

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"24.04", "22.04", 1}, {"22.04", "22.04", 0}, {"9", "9.0", 0}, {"10", "9.6", 1}, {"2022", "2019", 1}, {"9.a", "9.b", -1}} {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("%s vs %s: %d", c.a, c.b, got)
		}
	}
}

// N145: a refused JOB is identified by its object digest, which the server has as jobs.digest; bytes that aren't
// an envelope by their SHA-256.
func TestIntakeDigest(t *testing.T) {
	f := newFixture(t)
	td := f.addTask(t, script(nil), true)
	env, _ := f.job(t, td, nil, nil)
	d, _ := devtrust.Digest(env)
	if IntakeDigest(env) != d {
		t.Fatal("object digest")
	}
	other := []byte(`{"type":"JOB"}`)
	if IntakeDigest(other) != "sha256:"+hexSHA(other) {
		t.Fatal("raw digest")
	}
}

func hexSHA(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
