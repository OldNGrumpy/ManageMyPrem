// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package authz

import (
	"encoding/json"
	"testing"

	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/merkle"
	"mmp/common/payload"
	"mmp/common/refusal"
	"mmp/common/testauthn"
	"mmp/common/webauthn"
)

const rp = "mmp.example.test"

type approverT struct {
	a    *testauthn.Authenticator
	user string
}

func newApprover(t *testing.T, f *fixture, name string, roles ...string) approverT {
	a := testauthn.MustNew(webauthn.AlgEdDSA)
	u := ids.NewUUIDv7()
	f.pol.Approvers = append(f.pol.Approvers, a.Approver(u, name, true, roles...))
	return approverT{a, u}
}

func (ap approverT) sign(t *testing.T, role string, subject payload.ApprovalSubject, created, expires int64, origin string) []byte {
	t.Helper()
	env, err := envelope.New("APPROVAL", 1, inst, payload.Approval{ApprovalID: ids.NewUUIDv7(), Role: role, Subject: subject,
		UserID: ap.user, CreatedAt: created, ExpiresAt: expires})
	if err != nil {
		t.Fatal(err)
	}
	if err := ap.a.SignEnvelope(env, rp, origin); err != nil {
		t.Fatal(err)
	}
	b, _ := env.JSON()
	return b
}

func digestOf(t *testing.T, env []byte) string {
	o, code, err := envelope.Open(env, inst)
	if code != refusal.OK {
		t.Fatal(err)
	}
	return o.DigestString()
}

// Common 8.1 mode approval: a change task on a class that requires approval, at intake and at start.
func TestApprovalMode(t *testing.T) {
	f := newFixture(t)
	cls := f.st.Baseline.Classes["lab"]
	cls.ApprovalRequiredForChange = true
	f.st.Baseline.Classes["lab"] = cls
	alice := newApprover(t, f, "alice", "approve", "request")
	bob := newApprover(t, f, "bob", "approve", "request")
	mallory := approverT{testauthn.MustNew(webauthn.AlgES256), ids.NewUUIDv7()} // not in the policy
	td := f.addTask(t, script(func(tk *payload.Task) { tk.Risk = "change" }), true)
	env, j := f.job(t, td, func(j *payload.Job) { j.Authorization.Mode = "approval" }, nil)
	jd := digestOf(t, env)
	sub := payload.ApprovalSubject{JobDigest: jd}
	ok := func(a ...[]byte) Auth { return Auth{Approvals: a} }

	none, _ := f.job(t, td, nil, nil)
	if _, code, _ := AuthorizeJob(Intake, none, Auth{}, f.st, now); code != refusal.ApprovalMissing {
		t.Fatalf("mode none: %s", code)
	}
	if _, code, _ := AuthorizeJob(Intake, env, Auth{}, f.st, now); code != refusal.ApprovalMissing {
		t.Fatalf("no approvals: %s", code)
	}
	if _, code, _ := AuthorizeJob(Intake, env, Auth{Deferred: true}, f.st, now); code != refusal.OK {
		t.Fatalf("server pre-check: %s", code)
	}
	good := alice.sign(t, "approve", sub, now-60, now+3600, testauthn.NativeOrigin)
	d, code, err := AuthorizeJob(Intake, env, ok(good), f.st, now)
	if code != refusal.OK || len(d.Approvals) != 1 || d.Approvals[0].UserID != alice.user || d.Approvals[0].Origin != testauthn.NativeOrigin {
		t.Fatalf("approved job: %s %v", code, err)
	}
	// At start the approval must still be unexpired (D31).
	f.journal[j.JobID] = JournalEntry{Digest: jd, State: "queued"}
	if _, code, _ := AuthorizeJob(Start, env, ok(good), f.st, now+3601); code != refusal.ApprovalExpired && code != refusal.Expired {
		t.Fatalf("expired at start: %s", code)
	}
	shortJob, sj := f.job(t, td, func(j *payload.Job) { j.Authorization.Mode = "approval"; j.NotAfter = now + 7200 }, nil)
	shortAppr := alice.sign(t, "approve", payload.ApprovalSubject{JobDigest: digestOf(t, shortJob)}, now-60, now+600, testauthn.NativeOrigin)
	f.journal[sj.JobID] = JournalEntry{Digest: digestOf(t, shortJob), State: "queued"}
	if _, code, _ := AuthorizeJob(Start, shortJob, ok(shortAppr), f.st, now+601); code != refusal.ApprovalExpired {
		t.Fatalf("approval expired before the job window ended: %s", code)
	}
	delete(f.journal, j.JobID)

	other, _ := f.job(t, td, func(j *payload.Job) { j.Authorization.Mode = "approval" }, nil)
	cases := []struct {
		name string
		auth Auth
		want refusal.Code
	}{
		{"approval of another job", ok(alice.sign(t, "approve", payload.ApprovalSubject{JobDigest: digestOf(t, other)}, now-60, now+3600, testauthn.NativeOrigin)), refusal.ApprovalInvalid},
		{"expired", ok(alice.sign(t, "approve", sub, now-7200, now-1, testauthn.NativeOrigin)), refusal.ApprovalExpired},
		{"unknown key", ok(mallory.sign(t, "approve", sub, now-60, now+3600, testauthn.NativeOrigin)), refusal.ApprovalInvalid},
		{"request only", ok(alice.sign(t, "request", sub, now-60, now+3600, testauthn.NativeOrigin)), refusal.ApprovalMissing},
		{"origin not allowed", ok(alice.sign(t, "approve", sub, now-60, now+3600, "https://evil.example")), refusal.ApprovalOrigin},
		{"a JOB instead of an APPROVAL", ok(other), refusal.ApprovalInvalid},
		{"garbage", ok([]byte("{}")), refusal.ApprovalInvalid},
	}
	for _, c := range cases {
		if _, code, err := AuthorizeJob(Intake, env, c.auth, f.st, now); code != c.want {
			t.Errorf("%s: got %s (%v), want %s", c.name, code, err, c.want)
		}
	}

	// A sign-in assertion wrapped as an approval (T133, R215): its challenge isn't the object digest.
	nonce := make([]byte, 32)
	ch, _ := webauthn.LoginChallenge(nonce, rp)
	login, _ := alice.a.Assert(rp, testauthn.NativeOrigin, ch[:])
	fake, _ := envelope.New("APPROVAL", 1, inst, payload.Approval{ApprovalID: ids.NewUUIDv7(), Role: "approve", Subject: sub,
		UserID: alice.user, CreatedAt: now - 60, ExpiresAt: now + 3600})
	fake.Sigs = []envelope.Sig{login}
	fb, _ := fake.JSON()
	if _, code, _ := AuthorizeJob(Intake, env, ok(fb), f.st, now); code != refusal.ApprovalInvalid {
		t.Fatalf("sign-in assertion as approval: %s", code)
	}

	// Hardened: two distinct approvers, client origin only.
	f.pol.Mode = "hardened"
	f.pol.ApprovalRules.RequireDistinctApprover = true
	for k := range f.pol.ApprovalRules.Allowed {
		f.pol.ApprovalRules.Allowed[k] = []string{"client"}
	}
	areq := alice.sign(t, "request", sub, now-60, now+3600, testauthn.NativeOrigin)
	bappr := bob.sign(t, "approve", sub, now-60, now+3600, testauthn.NativeOrigin)
	aappr := alice.sign(t, "approve", sub, now-60, now+3600, testauthn.NativeOrigin)
	for _, c := range []struct {
		name string
		auth Auth
		want refusal.Code
	}{
		{"approve only", ok(bappr), refusal.ApprovalMissing},
		{"same approver twice", ok(areq, aappr), refusal.SameApprover},
		{"distinct", ok(areq, bappr), refusal.OK},
	} {
		if _, code, err := AuthorizeJob(Intake, env, c.auth, f.st, now); code != c.want {
			t.Errorf("hardened %s: got %s (%v), want %s", c.name, code, err, c.want)
		}
	}
	browser := testauthn.MustNew(webauthn.AlgES256)
	browser.Browser = true
	bob.a = browser
	f.pol.Approvers = append(f.pol.Approvers, browser.Approver(bob.user, "bob (browser)", false, "approve"))
	if _, code, _ := AuthorizeJob(Intake, env, ok(areq, bob.sign(t, "approve", sub, now-60, now+3600, "https://mmp.example.test")), f.st, now); code != refusal.ApprovalOrigin {
		t.Fatalf("browser approval in hardened mode: %s", code)
	}

	// Device-bound: a synced passkey (BE=1) is refused, a key registered device_bound false too.
	f.pol.ApprovalRules.RequireDeviceBound = true
	if _, code, _ := AuthorizeJob(Intake, env, ok(areq, bappr), f.st, now); code != refusal.OK {
		t.Fatalf("device-bound keys: %s", code)
	}
	alice.a.BackupEligible = true
	if _, code, _ := AuthorizeJob(Intake, env, ok(alice.sign(t, "request", sub, now-60, now+3600, testauthn.NativeOrigin), bappr), f.st, now); code != refusal.ApprovalNotDeviceBound {
		t.Fatalf("synced passkey: %s", code)
	}
	alice.a.BackupEligible = false
	// Revoked approver key.
	f.st.ApproverRevoked = func(k string) bool { return k == alice.a.KeyID() }
	if _, code, _ := AuthorizeJob(Intake, env, ok(areq, bappr), f.st, now); code != refusal.ApprovalInvalid {
		t.Fatalf("revoked key: %s", code)
	}
	f.st.ApproverRevoked = nil
	// Counter regression is reported, not refused (F2).
	f.st.Counters = func(string) uint32 { return 1000 }
	d, code, _ = AuthorizeJob(Intake, env, ok(areq, bappr), f.st, now)
	if code != refusal.OK || !d.Approvals[0].CounterRegression {
		t.Fatalf("counter regression: %s", code)
	}
}

// Batch approvals (Common 6.5): the approver signs the Merkle root; the job carries batch_id and gets its proof.
func TestBatchApproval(t *testing.T) {
	f := newFixture(t)
	alice := newApprover(t, f, "alice", "approve")
	td := f.addTask(t, script(func(tk *payload.Task) { tk.Risk = "privileged"; tk.RunAs = "system" }), true)
	batch := ids.NewUUIDv7()
	var envs [][]byte
	var mj []merkle.Job
	for i := 0; i < 3; i++ {
		e, j := f.job(t, td, func(j *payload.Job) { j.Authorization = payload.Authorization{Mode: "approval", BatchID: batch} }, nil)
		envs = append(envs, e)
		mj = append(mj, merkle.Job{ID: j.JobID, Digest: digestOf(t, e)})
	}
	b, err := merkle.Build(mj)
	if err != nil {
		t.Fatal(err)
	}
	appr := alice.sign(t, "approve", payload.ApprovalSubject{BatchRoot: b.Root, Count: 3}, now-60, now+3600, testauthn.NativeOrigin)
	for i, id := range b.Order {
		var env []byte
		for k, j := range mj {
			if j.ID == id {
				env = envs[k]
			}
		}
		pb, _ := json.Marshal(b.ProofFor(i))
		if _, code, err := AuthorizeJob(Intake, env, Auth{Approvals: [][]byte{appr}, BatchProof: pb}, f.st, now); code != refusal.OK {
			t.Fatalf("job %d of the batch: %s %v", i, code, err)
		}
		if _, code, _ := AuthorizeJob(Intake, env, Auth{Approvals: [][]byte{appr}}, f.st, now); code != refusal.ApprovalInvalid {
			t.Fatalf("batch job without proof: %s", code)
		}
		wrong := b.ProofFor((i + 1) % 3)
		wb, _ := json.Marshal(wrong)
		if _, code, _ := AuthorizeJob(Intake, env, Auth{Approvals: [][]byte{appr}, BatchProof: wb}, f.st, now); code != refusal.ApprovalInvalid {
			t.Fatalf("another job's proof: %s", code)
		}
	}
	// A count the approver didn't sign (F5).
	bad := alice.sign(t, "approve", payload.ApprovalSubject{BatchRoot: b.Root, Count: 4}, now-60, now+3600, testauthn.NativeOrigin)
	pb, _ := json.Marshal(b.ProofFor(0))
	var first []byte
	for k, j := range mj {
		if j.ID == b.Order[0] {
			first = envs[k]
		}
	}
	if _, code, _ := AuthorizeJob(Intake, first, Auth{Approvals: [][]byte{bad}, BatchProof: pb}, f.st, now); code != refusal.ApprovalInvalid {
		t.Fatalf("count mismatch: %s", code)
	}
}
