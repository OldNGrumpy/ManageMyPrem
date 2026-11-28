// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package authz

import (
	"testing"

	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/common/refusal"
	"mmp/common/standing"
	"mmp/common/testauthn"
)

// standingEnv builds a STANDING_APPROVAL signed by the given approvers (each adds its WebAuthn entry).
func standingEnv(t *testing.T, sa payload.StandingApproval, signers ...approverT) []byte {
	t.Helper()
	env, err := envelope.New("STANDING_APPROVAL", 1, inst, sa)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range signers {
		if err := s.a.SignEnvelope(env, rp, testauthn.NativeOrigin); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := env.JSON()
	return b
}

// Common 8.1 mode standing (D13, 5.10): threshold, revocation, validity, device and task match, parameter
// constraints, the standing approval's windows and the per-day quota counted at start.
func TestStandingMode(t *testing.T) {
	f := newFixture(t)
	cls := f.st.Baseline.Classes["lab"]
	cls.ApprovalRequiredForChange = true
	cls.AllowStandingApprovals = true
	cls.MaintenanceWindows = append(cls.MaintenanceWindows, payload.Window{ID: "evening", Days: []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"},
		Start: "20:00", End: "21:00", TZ: "UTC"}) // now is 08:00 UTC
	f.st.Baseline.Classes["lab"] = cls
	alice := newApprover(t, f, "alice", "approve", "standing")
	bob := newApprover(t, f, "bob", "standing")
	carol := newApprover(t, f, "carol", "approve") // no standing role
	td := f.addTask(t, script(func(tk *payload.Task) { tk.Risk = "change" }), true)
	other := f.addTask(t, script(func(tk *payload.Task) { tk.TaskID = "lab.other"; tk.Risk = "change" }), true)
	three := int64(3)
	sid := ids.NewUUIDv7()
	base := func() payload.StandingApproval {
		return payload.StandingApproval{StandingID: sid, ValidFrom: now - 3600, ValidUntil: now + 30*86400,
			Tasks:         []payload.StandingTask{{TaskID: "lab.echo", ParamConstraints: map[string]payload.Constraint{"count": {Max: &three}}}},
			DeviceClasses: []string{"lab"}, MaxJobsPerDevicePerDay: 2, Purpose: "nightly echo"}
	}
	job := func(edit func(*payload.Job)) []byte {
		env, j := f.job(t, td, func(j *payload.Job) {
			j.Authorization = payload.Authorization{Mode: "standing", StandingID: sid}
			if edit != nil {
				edit(j)
			}
		}, nil)
		f.journal[j.JobID] = JournalEntry{Digest: digestOf(t, env), State: "queued"}
		return env
	}
	good := standingEnv(t, base(), alice)
	usage := map[string]int64{}
	f.st.StandingUsage = func(id, day string) int64 { return usage[id+"/"+day] }
	revoked := map[string]bool{}
	f.st.StandingRevoked = func(id string) bool { return revoked[id] }

	run := func(name string, phase Phase, env []byte, sa []byte, want refusal.Code) *Decision {
		t.Helper()
		if phase == Intake {
			var j payload.Job
			o, _, _ := envelope.Open(env, inst)
			o.DecodeChecked(&j)
			delete(f.journal, j.JobID)
			defer func() { f.journal[j.JobID] = JournalEntry{Digest: o.DigestString(), State: "queued"} }()
		}
		d, code, err := AuthorizeJob(phase, env, Auth{Standing: sa}, f.st, now)
		if code != want {
			t.Fatalf("%s: got %s (%v), want %s", name, code, err, want)
		}
		return d
	}
	j1 := job(nil)
	d := run("simple mode, one approver, intake", Intake, j1, good, refusal.OK)
	if d.Standing == nil || d.Standing.SA.StandingID != sid || d.Need != "approval" {
		t.Fatalf("decision %+v", d)
	}
	run("start", Start, j1, good, refusal.OK)
	run("no standing approval delivered", Intake, j1, nil, refusal.StandingNoMatch)
	run("signed by an approver without the standing role", Intake, j1, standingEnv(t, base(), carol), refusal.SigThreshold)
	run("unsigned", Intake, j1, standingEnv(t, base()), refusal.SigThreshold)

	// Quota: counted by the caller at start (D13); two started today use it up.
	usage[sid+"/"+standing.Day(now)] = 2
	run("quota used up at start", Start, j1, good, refusal.StandingQuota)
	run("quota isn't checked at intake", Intake, j1, good, refusal.OK)
	usage[sid+"/"+standing.Day(now)] = 1
	run("one left", Start, j1, good, refusal.OK)

	revoked[sid] = true
	run("revoked", Start, j1, good, refusal.StandingExpired)
	revoked[sid] = false

	mod := func(edit func(*payload.StandingApproval)) []byte {
		sa := base()
		edit(&sa)
		return standingEnv(t, sa, alice)
	}
	run("expired", Start, j1, mod(func(s *payload.StandingApproval) { s.ValidFrom, s.ValidUntil = now-86400, now-60 }), refusal.StandingExpired)
	run("not valid yet at start", Start, j1, mod(func(s *payload.StandingApproval) { s.ValidFrom, s.ValidUntil = now+60, now+86400 }), refusal.StandingExpired)
	run("valid soon is fine at intake when the job window overlaps", Intake, j1, mod(func(s *payload.StandingApproval) { s.ValidFrom, s.ValidUntil = now+60, now+86400 }), refusal.OK)
	run("another standing_id", Intake, j1, mod(func(s *payload.StandingApproval) { s.StandingID = ids.NewUUIDv7() }), refusal.StandingNoMatch)
	run("other classes", Intake, j1, mod(func(s *payload.StandingApproval) { s.DeviceClasses = []string{"prod"} }), refusal.StandingNoMatch)
	run("by device ID", Intake, j1, mod(func(s *payload.StandingApproval) { s.DeviceClasses, s.DeviceIDs = nil, []string{device} }), refusal.OK)
	run("other task", Intake, j1, mod(func(s *payload.StandingApproval) { s.Tasks[0].TaskID = "lab.other" }), refusal.StandingNoMatch)
	run("digest listed", Intake, j1, mod(func(s *payload.StandingApproval) { s.Tasks[0].TaskDigests = []string{td} }), refusal.OK)
	run("other digest listed", Intake, j1, mod(func(s *payload.StandingApproval) { s.Tasks[0].TaskDigests = []string{other} }), refusal.StandingNoMatch)
	run("param outside the constraint", Intake, job(func(j *payload.Job) { j.Params = map[string]any{"count": 4} }), good, refusal.Params)
	run("standing windows: outside waits at start", Start, j1, mod(func(s *payload.StandingApproval) { s.WindowIDs = []string{"evening"} }), refusal.Window)
	run("standing windows: inside", Start, j1, mod(func(s *payload.StandingApproval) { s.WindowIDs = []string{"always"} }), refusal.OK)

	// Hardened mode: two distinct approvers; two keys of one user count once.
	f.pol.Mode = "hardened"
	run("hardened, one approver", Intake, j1, good, refusal.SigThreshold)
	alice2 := approverT{testauthn.MustNew(alice.a.Alg), alice.user}
	f.pol.Approvers = append(f.pol.Approvers, alice2.a.Approver(alice.user, "alice 2", true, "standing"))
	run("hardened, one user with two keys", Intake, j1, standingEnv(t, base(), alice, alice2), refusal.SigThreshold)
	run("hardened, two approvers", Intake, j1, standingEnv(t, base(), alice, bob), refusal.OK)
	f.pol.Mode = "simple"

	cls.AllowStandingApprovals = false
	f.st.Baseline.Classes["lab"] = cls
	run("baseline disallows", Intake, j1, good, refusal.StandingDisallowed)
}
