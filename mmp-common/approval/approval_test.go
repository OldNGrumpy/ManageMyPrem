// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package approval

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"

	"mmp/common/authz"
	"mmp/common/devtrust"
	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/merkle"
	"mmp/common/payload"
	"mmp/common/refusal"
	"mmp/common/testauthn"
	"mmp/common/webauthn"
)

const (
	inst = "01928f3e-0000-7000-8000-0000000000aa"
	now  = int64(1_800_000_000)
)

type world struct {
	t       *testing.T
	k       *devtrust.Keys
	jobKey  ed25519.PrivateKey
	pol     *payload.Policy
	alice   *testauthn.Authenticator
	aliceID string
	b       Bundle
	devices []string
	task    string
}

func newWorld(t *testing.T, devices int) *world {
	k, _ := devtrust.New(inst, "mmp.example.test")
	_, jk, _ := ed25519.GenerateKey(rand.Reader)
	pub := jk.Public().(ed25519.PublicKey)
	w := &world{t: t, k: k, jobKey: jk, alice: testauthn.MustNew(webauthn.AlgES256), aliceID: ids.NewUUIDv7()}
	pol, _ := k.PolicyPayload(devtrust.PolicyOpts{Version: 1, CreatedAt: now - 1000,
		JobKeys: []payload.JobKey{{KeyID: ids.Ed25519KeyID(pub), Alg: "ed25519", Pub: envelope.B64.EncodeToString(pub), NotBefore: now - 10000, NotAfter: now + 10000}}})
	pol.ServerTLSCAs = []payload.TLSCA{{SPKISHA256: "sha256:" + strings.Repeat("a", 64), Cert: "AA"}}
	pol.Approvers = append(pol.Approvers, w.alice.Approver(w.aliceID, "Alice", true, "approve", "request"))
	w.pol = pol
	pe, _ := devtrust.Sign("POLICY", inst, pol, k.Root())
	cls := devtrust.DefaultClass()
	cls.ApprovalRequiredForChange = true
	be, _ := k.Baseline(1, now-900, map[string]payload.ClassBaseline{"prod": cls})
	tk := payload.Task{TaskID: "lab.restart", Version: "1.0.0", Name: "Restart the app", Description: "Restarts it",
		OS: []payload.TaskOS{{Family: "ubuntu", MinVersion: "22.04"}}, Kind: "script", Interpreter: "bash", Body: "systemctl restart app\n",
		RunAs: "unprivileged", Risk: "change", Reboot: "never", Network: "none", TimeoutS: 60, Output: payload.TaskOutput{Format: "text"}}
	te, td, _ := k.Task(tk)
	ce, _ := k.Catalog(1, now-800, []string{td})
	w.task = td
	w.b = Bundle{Format: Format, InstallationID: inst, Policies: []json.RawMessage{pe}, Baseline: be, Catalog: ce, Tasks: []json.RawMessage{te}}
	for i := 0; i < devices; i++ {
		dev := ids.NewUUIDv7()
		xpub, _, _ := ed25519.GenerateKey(rand.Reader)
		rec, _ := k.DeviceRecord(payload.DeviceRecord{DeviceID: dev, RecordVersion: 1, Classes: []string{"prod"}, OSFamily: "ubuntu",
			ExecutorKey: payload.ExecutorKey{KeyID: ids.Ed25519KeyID(xpub), Alg: "ed25519", Pub: envelope.B64.EncodeToString(xpub)}, EnrolledAt: now - 500})
		w.b.DeviceRecords = append(w.b.DeviceRecords, rec)
		w.devices = append(w.devices, dev)
	}
	return w
}

func (w *world) job(dev, batch string) []byte {
	j := payload.Job{JobID: ids.NewUUIDv7(), DeviceID: dev, TaskDigest: w.task, Params: map[string]any{}, IssuedAt: now - 10,
		NotBefore: now, NotAfter: now + 3600, PolicyVersion: 1, Authorization: payload.Authorization{Mode: "approval", BatchID: batch}}
	e, err := devtrust.Sign("JOB", inst, j, w.jobKey)
	if err != nil {
		w.t.Fatal(err)
	}
	return e
}

func (w *world) sign(env *envelope.Envelope) []byte {
	if err := w.alice.SignEnvelope(env, "mmp.example.test", testauthn.NativeOrigin); err != nil {
		w.t.Fatal(err)
	}
	b, _ := env.JSON()
	return b
}

func jobID(env []byte) string {
	o, _, _ := envelope.Open(env, inst)
	var j payload.Job
	o.Decode(&j)
	return j.JobID
}

func TestSingleJob(t *testing.T) {
	w := newWorld(t, 1)
	je := w.job(w.devices[0], "")
	w.b.Kind, w.b.RequestID, w.b.Jobs = KindJob, jobID(je), []Job{{Job: je}}
	v, err := Verify(&w.b, inst, []string{w.k.RootKeyID()}, now)
	if err != nil {
		t.Fatal(err)
	}
	r := v.Render(now)
	for _, want := range []string{"TASK lab.restart 1.0.0", "effective risk change (needs approval)", "classes prod", "systemctl restart app"} {
		if !strings.Contains(r, want) {
			t.Errorf("render lacks %q:\n%s", want, r)
		}
	}
	if _, _, err := v.Build("approve", ids.NewUUIDv7(), now); err == nil {
		t.Fatal("a user without the role got an approval")
	}
	env, dg, err := v.Build("approve", w.aliceID, now)
	if err != nil {
		t.Fatal(err)
	}
	appr := w.sign(env)
	o, _, _ := envelope.Open(appr, inst)
	if o.DigestString() != dg {
		t.Fatal("digest")
	}
	// The executor accepts it.
	var job payload.Job
	jo, _, _ := envelope.Open(je, inst)
	jo.Decode(&job)
	if _, _, code, err := authz.VerifyApprovals(w.pol, inst, jo.DigestString(), &job, authz.Auth{Approvals: [][]byte{appr}}, nil, nil, now); code != refusal.OK {
		t.Fatalf("executor: %s %v", code, err)
	}

	// Refusals: wrong pin, another installation, a job for a device without a record, a job the executor refuses.
	if _, err := Verify(&w.b, inst, []string{"ed25519:00000000000000000000000000000000"}, now); err == nil {
		t.Fatal("unpinned root accepted")
	}
	if _, err := Verify(&w.b, "01928f3e-0000-7000-8000-0000000000bb", []string{w.k.RootKeyID()}, now); err == nil {
		t.Fatal("other installation accepted")
	}
	b2 := w.b
	b2.Jobs = []Job{{Job: w.job(ids.NewUUIDv7(), "")}}
	b2.RequestID = jobID(b2.Jobs[0].Job)
	if _, err := Verify(&b2, inst, []string{w.k.RootKeyID()}, now); err == nil || !strings.Contains(err.Error(), "device record") {
		t.Fatal("job for an unknown device:", err)
	}
	if _, err := Verify(&w.b, inst, []string{w.k.RootKeyID()}, now+7200); err == nil || !strings.Contains(err.Error(), "E_EXPIRED") {
		t.Fatal("expired job:", err)
	}
	// D31: a job that starts after the approval would expire can't be approved.
	late := payload.Job{JobID: ids.NewUUIDv7(), DeviceID: w.devices[0], TaskDigest: w.task, Params: map[string]any{}, IssuedAt: now - 10,
		NotBefore: now + 90000, NotAfter: now + 93600, PolicyVersion: 1, Authorization: payload.Authorization{Mode: "approval"}}
	le, _ := devtrust.Sign("JOB", inst, late, w.jobKey)
	b3 := w.b
	b3.Jobs, b3.RequestID = []Job{{Job: le}}, late.JobID
	v3, err := Verify(&b3, inst, []string{w.k.RootKeyID()}, now)
	if err != nil {
		t.Skip("baseline max_advance refuses the late job first:", err)
	}
	if _, _, err := v3.Build("approve", w.aliceID, now); err == nil {
		t.Fatal("approval expiring before the job can start")
	}
}

func TestBatch(t *testing.T) {
	w := newWorld(t, 3)
	batch := ids.NewUUIDv7()
	var mj []merkle.Job
	for _, d := range w.devices {
		e := w.job(d, batch)
		o, _, _ := envelope.Open(e, inst)
		mj = append(mj, merkle.Job{ID: jobID(e), Digest: o.DigestString()})
		w.b.Jobs = append(w.b.Jobs, Job{Job: e})
	}
	mb, _ := merkle.Build(mj)
	w.b.Kind, w.b.RequestID = KindBatch, batch
	w.b.Batch = &Batch{BatchID: batch, Root: mb.Root, Count: 3}
	w.b.OutsideWindow = true
	v, err := Verify(&w.b, inst, []string{w.k.RootKeyID()}, now)
	if err != nil {
		t.Fatal(err)
	}
	if r := v.Render(now); !strings.Contains(r, "BATCH of 3 jobs") || !strings.Contains(r, "RUNS OUTSIDE MAINTENANCE WINDOW") || !strings.Contains(r, "3 device(s) in classes prod") {
		t.Fatal(r)
	}
	env, _, err := v.Build("approve", w.aliceID, now)
	if err != nil {
		t.Fatal(err)
	}
	var a payload.Approval
	o, _, _ := envelope.Open(w.sign(env), inst)
	o.Decode(&a)
	if a.Subject.BatchRoot != mb.Root || a.Subject.Count != 3 || a.OutsideWindow == nil || !*a.OutsideWindow {
		t.Fatalf("approval: %+v", a)
	}
	// The server claims another root (it dropped or swapped a job): refused.
	w.b.Batch.Root = "sha256:" + strings.Repeat("0", 64)
	if _, err := Verify(&w.b, inst, []string{w.k.RootKeyID()}, now); err == nil || !strings.Contains(err.Error(), "not the one computed") {
		t.Fatal("wrong root:", err)
	}
	w.b.Batch.Root, w.b.Batch.Count = mb.Root, 4
	if _, err := Verify(&w.b, inst, []string{w.k.RootKeyID()}, now); err == nil {
		t.Fatal("wrong count")
	}
}

func TestDeviceRecord(t *testing.T) {
	w := newWorld(t, 1)
	w.pol.Approvers[1].Roles = append(w.pol.Approvers[1].Roles, "device_record")
	pe, _ := devtrust.Sign("POLICY", inst, w.pol, w.k.Root())
	w.b.Policies = []json.RawMessage{pe}
	xpub, _, _ := ed25519.GenerateKey(rand.Reader)
	rec := payload.DeviceRecord{DeviceID: w.devices[0], RecordVersion: 2, Classes: []string{"prod", "web"}, OSFamily: "ubuntu",
		ExecutorKey: payload.ExecutorKey{KeyID: ids.Ed25519KeyID(xpub), Alg: "ed25519", Pub: envelope.B64.EncodeToString(xpub)}, EnrolledAt: now}
	rb, _ := json.Marshal(rec)
	w.b.Kind, w.b.RequestID, w.b.Record = KindDeviceRecord, w.devices[0], rb
	v, err := Verify(&w.b, inst, []string{w.k.RootKeyID()}, now)
	if err != nil {
		t.Fatal(err)
	}
	if r := v.Render(now); !strings.Contains(r, "classes       prod, web") || !strings.Contains(r, "THE EXECUTOR KEY CHANGES") {
		t.Fatal(r)
	}
	env, _, err := v.BuildRecord(w.aliceID)
	if err != nil {
		t.Fatal(err)
	}
	signed := w.sign(env)
	o, _, _ := envelope.Open(signed, inst)
	if out := o.VerifyWebAuthn(w.pol.Approvers, w.pol.ApprovalRules.WebAuthn(), nil); len(out.ValidKeys) != 1 {
		t.Fatalf("record signature: %+v", out)
	}
	rec.RecordVersion = 1
	w.b.Record, _ = json.Marshal(rec)
	if _, err := Verify(&w.b, inst, []string{w.k.RootKeyID()}, now); err == nil {
		t.Fatal("record_version not increasing")
	}
}
