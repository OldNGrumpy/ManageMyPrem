// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows

package executor

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"mmp/common/devtrust"
	"mmp/common/envelope"
	"mmp/common/payload"
	"mmp/common/refusal"
	"mmp/common/revocation"
)

func (r *rig) revoke(rev payload.Revocation, keys ...ed25519.PrivateKey) ([]byte, string) {
	r.t.Helper()
	if rev.Reason == "" {
		rev.Reason = "test"
	}
	if len(keys) == 0 {
		keys = []ed25519.PrivateKey{r.keys.CatalogKey()}
	}
	env, err := devtrust.Sign("REVOCATION", inst, rev, keys...)
	if err != nil {
		r.t.Fatal(err)
	}
	d, _ := devtrust.Digest(env)
	return env, d
}

func ptr(s string) *string { return &s }
func i64(n int64) *int64   { return &n }

func (r *rig) held() payload.Held {
	r.t.Helper()
	v, err := r.x.Versions()
	if err != nil {
		r.t.Fatal(err)
	}
	return v.Held
}

// Slice 8: ordinary revocations through the hash chain, enforcement at intake and start, forks in STATUS.
func TestRevocationInstall(t *testing.T) {
	r := newRig(t)
	ds := r.catalog(1, script("lab.a", "true", "text", 30), script("lab.b", "true", "text", 30))
	// A job for lab.a queued before the revocation (not_before in 5 minutes).
	env, queued := r.job(ds[0], func(j *payload.Job) { j.NotBefore = time.Now().Unix() + 300 })
	if resp := r.submit(env); resp.State != "queued" {
		t.Fatalf("queue: %+v", resp)
	}
	rev1, d1 := r.revoke(payload.Revocation{RevocationSeq: 1, Items: []payload.RevItem{{Kind: "task_digest", Ref: ds[0]}}})
	if resp := r.install(rev1); !resp.Installed {
		t.Fatalf("rev 1: %+v", resp)
	}
	// The queued job is refused with a signed RESULT, a new one at intake.
	if res := r.results(queued.JobID, "refused"); res[len(res)-1].RefusalCode != string(refusal.TaskRevoked) {
		t.Fatalf("queued: %+v", res)
	}
	env2, j2 := r.job(ds[0], nil)
	if resp := r.submit(env2); resp.Refusal != string(refusal.TaskRevoked) {
		t.Fatalf("intake: %+v", resp)
	}
	r.results(j2.JobID, "refused")
	if h := r.held(); h.Revocation != 1 {
		t.Fatalf("held %d", h.Revocation)
	}
	// Rollback, gap and wrong signer change nothing.
	if resp := r.install(rev1); resp.Refusal != string(refusal.VersionRollback) {
		t.Fatalf("again: %+v", resp)
	}
	gap, _ := r.revoke(payload.Revocation{RevocationSeq: 3, PrevDigest: ptr(d1), Items: []payload.RevItem{{Kind: "task_digest", Ref: ds[1]}}})
	if resp := r.install(gap); resp.Refusal != string(refusal.RevocationGap) {
		t.Fatalf("gap: %+v", resp)
	}
	_, stranger, _ := ed25519.GenerateKey(nil)
	forged, _ := r.revoke(payload.Revocation{RevocationSeq: 2, PrevDigest: ptr(d1), Items: []payload.RevItem{{Kind: "task_digest", Ref: ds[1]}}}, stranger)
	if resp := r.install(forged); resp.Refusal != string(refusal.SigThreshold) {
		t.Fatalf("forged: %+v", resp)
	}
	// A fork (prev_digest names another head) fails closed and shows in STATUS until a linking revocation installs.
	fork, _ := r.revoke(payload.Revocation{RevocationSeq: 2, PrevDigest: ptr("sha256:" + hex64('a')),
		Items: []payload.RevItem{{Kind: "task_digest", Ref: ds[1]}}})
	if resp := r.install(fork); resp.Refusal != string(refusal.RevocationFork) {
		t.Fatalf("fork: %+v", resp)
	}
	if s := r.status(); !slices.Contains(s.Warnings, "W_REVOCATION_FORK") || s.Held.Revocation != 1 {
		t.Fatalf("status after fork: %+v %+v", s.Warnings, s.Held)
	}
	ak := r.keys.ApproverEntry().KeyID
	rev2, _ := r.revoke(payload.Revocation{RevocationSeq: 2, PrevDigest: ptr(d1), Items: []payload.RevItem{{Kind: "approver_key", Ref: ak}}})
	if resp := r.install(rev2); !resp.Installed {
		t.Fatalf("rev 2: %+v", resp)
	}
	if s := r.status(); slices.Contains(s.Warnings, "W_REVOCATION_FORK") || s.Held.Revocation != 2 {
		t.Fatalf("status after link: %+v %+v", s.Warnings, s.Held)
	}
	st, err := r.x.Jobs.State(r.x.Store.DB)
	if err != nil {
		t.Fatal(err)
	}
	if !st.ApproverRevoked(ak) || st.ApproverRevoked("other") {
		t.Fatal("approver_key not enforced")
	}
	// lab.b still runs.
	env3, j3 := r.job(ds[1], nil)
	if resp := r.submit(env3); !resp.Accepted {
		t.Fatalf("lab.b: %+v", resp)
	}
	r.results(j3.JobID, "finished")
}

// A task revoked after its job was queued, where the install-time sweep missed it (task_id revoked after the job
// passed intake), is refused at start by the pipeline.
func TestRevokedAtStart(t *testing.T) {
	r := newRig(t)
	ds := r.catalog(1, script("lab.a", "true", "text", 30))
	env, j := r.job(ds[0], func(x *payload.Job) { x.NotBefore = time.Now().Unix() + 2 })
	if resp := r.submit(env); resp.State != "queued" {
		t.Fatalf("queue: %+v", resp)
	}
	r.x.Install.OnRevoked = nil // only the start check remains
	rev, _ := r.revoke(payload.Revocation{RevocationSeq: 1, Items: []payload.RevItem{{Kind: "task_id", Ref: "lab.a"}}})
	if resp := r.install(rev); !resp.Installed {
		t.Fatalf("rev: %+v", resp)
	}
	if res := r.results(j.JobID, "refused"); res[len(res)-1].RefusalCode != string(refusal.TaskRevoked) {
		t.Fatalf("%+v", res)
	}
}

// Checkpoint parts: a device enrolled after a signer was removed gets the full list from a set, part by part, then
// the ordinary revocations above it; recovery parts need the trust root and their head.
func TestCheckpointInstall(t *testing.T) {
	r := newRig(t)
	ds := r.catalog(1, script("lab.a", "true", "text", 30), script("lab.b", "true", "text", 30))
	set := "01928f3e-0000-7000-8000-0000000000c1"
	h2, h3 := "sha256:"+hex64('2'), "sha256:"+hex64('3')
	p1, _ := r.revoke(payload.Revocation{RevocationSeq: 2, Checkpoint: true, CheckpointSet: set, Part: 1, Parts: 2, CheckpointBase: i64(0),
		HeadDigest: h2, Items: []payload.RevItem{{Kind: "task_digest", Ref: ds[0]}}})
	p2, _ := r.revoke(payload.Revocation{RevocationSeq: 3, Checkpoint: true, CheckpointSet: set, Part: 2, Parts: 2, CheckpointBase: i64(2),
		HeadDigest: h3, Items: []payload.RevItem{{Kind: "task_digest", Ref: ds[1]}}})
	if resp := r.install(p2); resp.Refusal != string(refusal.RevocationGap) {
		t.Fatalf("part 2 first: %+v", resp)
	}
	for _, p := range [][]byte{p1, p2} {
		if resp := r.install(p); !resp.Installed {
			t.Fatalf("part: %+v", resp)
		}
	}
	if resp := r.install(p1); resp.Refusal != string(refusal.VersionRollback) {
		t.Fatalf("part 1 again: %+v", resp)
	}
	env, _ := r.job(ds[1], nil)
	if resp := r.submit(env); resp.Refusal != string(refusal.TaskRevoked) {
		t.Fatalf("revoked by part 2: %+v", resp)
	}
	// The next ordinary revocation links to the last part's head_digest.
	o4, _ := r.revoke(payload.Revocation{RevocationSeq: 4, PrevDigest: ptr(h3), Items: []payload.RevItem{{Kind: "task_id", Ref: "lab.c"}}})
	if resp := r.install(o4); !resp.Installed {
		t.Fatalf("rev 4: %+v", resp)
	}
	// Recovery part (N32, R190): catalog signers alone never suffice; the head must be the recovery head.
	rec := payload.Revocation{RevocationSeq: 9, Checkpoint: true, CheckpointSet: "01928f3e-0000-7000-8000-0000000000c2", Part: 1, Parts: 1,
		CheckpointBase: i64(0), Recovery: true, Reason: "recovery", HeadDigest: "sha256:" + hex64('9'),
		Items: []payload.RevItem{{Kind: "task_digest", Ref: ds[0]}, {Kind: "task_digest", Ref: ds[1]}, {Kind: "task_id", Ref: "lab.c"}}}
	cat, _ := r.revoke(rec)
	if resp := r.install(cat); resp.Refusal != string(refusal.SigThreshold) {
		t.Fatalf("recovery by catalog: %+v", resp)
	}
	wrong, _ := r.revoke(rec, r.keys.Root())
	if resp := r.install(wrong); resp.Refusal != string(refusal.Schema) {
		t.Fatalf("recovery head: %+v", resp)
	}
	o, _, _ := envelope.Open(wrong, inst)
	h, _ := revocation.RecoveryHeadPayload(o.PayloadBytes)
	rec.HeadDigest = h
	good, _ := r.revoke(rec, r.keys.Root())
	if resp := r.install(good); !resp.Installed {
		t.Fatalf("recovery: %+v", resp)
	}
	o5, _ := r.revoke(payload.Revocation{RevocationSeq: 10, PrevDigest: ptr(h), Items: []payload.RevItem{{Kind: "task_id", Ref: "lab.d"}}})
	if resp := r.install(o5); !resp.Installed {
		t.Fatalf("after recovery: %+v", resp)
	}
}

func hex64(c byte) string {
	b := make([]byte, 64)
	for i := range b {
		b[i] = c
	}
	return string(b)
}

// N246: the recovery_agreement vectors through the executor's install of a trust-root-signed envelope.
func TestRecoveryAgreementInstall(t *testing.T) {
	wd, _ := os.Getwd()
	var b []byte
	for d := wd; d != filepath.Dir(d) && b == nil; d = filepath.Dir(d) {
		b, _ = os.ReadFile(filepath.Join(d, "ContractVectors", "testvectors", "recovery_agreement.json"))
	}
	var v struct {
		Cases []struct {
			Name   string
			Input  struct{ Payload string }
			Expect struct{ Result string }
		}
	}
	if err := json.Unmarshal(b, &v); err != nil || len(v.Cases) == 0 {
		t.Fatalf("recovery_agreement vectors: %v", err)
	}
	for _, c := range v.Cases {
		r := newRig(t) // a fresh device each time: an accepted part moves held to 31
		env, err := devtrust.Sign("REVOCATION", inst, json.RawMessage(c.Input.Payload), r.keys.Root())
		if err != nil {
			t.Fatal(err)
		}
		resp := r.install(env)
		got := resp.Refusal
		if resp.Installed {
			got = "accepted"
		}
		if got != c.Expect.Result {
			t.Errorf("%s: install %s, want %s", c.Name, got, c.Expect.Result)
		}
	}
}
