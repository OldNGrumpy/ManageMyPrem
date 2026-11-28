// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package jobs_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"mmp/common/envelope"
	"mmp/common/payload"
	"mmp/common/policy"
	"mmp/common/refusal"
	"mmp/server/internal/db"
	"mmp/server/internal/fixture"
	"mmp/server/internal/jobs"
)

// LLD Server 7.7 (N296): undelivered jobs are cancelled at once; delivered and queued ones get one CANCEL per device
// signed with the job key and wait in cancel_pending, which a RESULT cancelled or the job's own final RESULT ends and
// the sweep treats like queued; final jobs stay; a batch cancel cancels its jobs and the batch. Each change is audited
// with the actor and the reason. Deliverable drops a job cancelled while a work response was built.
func TestCancel(t *testing.T) {
	priv := fixture.Script("lab.priv", "true", "text")
	priv.RunAs, priv.Risk = "system", "privileged"
	f := fixture.New(t, priv)
	ctx := context.Background()
	c := &jobs.Canceller{DB: f.DB, Signer: f.JobKey, InstallationID: f.Installation, Now: time.Now}
	mk := func() string {
		id, _, err := f.Creator.Create(ctx, jobs.Request{DeviceID: f.DeviceID, TaskDigest: f.Tasks["lab.uptime"], CreatedBy: "test"})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	state := func(id string) string {
		var s string
		f.DB.QueryRow("SELECT state FROM jobs WHERE job_id = ?", id).Scan(&s)
		return s
	}
	adv := func(id, to string) {
		db.Tx(ctx, f.DB, func(tx *sql.Tx) error { _, err := jobs.Advance(ctx, tx, id, to, "", "device:x"); return err })
	}
	deliver := func(id string) {
		db.Tx(ctx, f.DB, func(tx *sql.Tx) error { return jobs.MarkDelivered(ctx, tx, []string{id}, time.Now().Unix()) })
	}
	ready, delivered, queued, done := mk(), mk(), mk(), mk()
	deliver(delivered)
	deliver(queued)
	adv(queued, "queued")
	deliver(done)
	adv(done, "finished")
	awaiting, _, st, err := f.Creator.CreateWithState(ctx, jobs.Request{DeviceID: f.DeviceID, TaskDigest: f.Tasks["lab.priv"], CreatedBy: "test"})
	if err != nil || st != "awaiting_approval" {
		t.Fatal(st, err)
	}

	outs, err := c.CancelJobs(ctx, []string{ready, delivered, queued, done, awaiting}, "admin:alice", "wrong task")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{ready: "cancelled", delivered: "cancel_pending", queued: "cancel_pending", done: "finished", awaiting: "cancelled"}
	var cancelID string
	for _, o := range outs {
		if o.To != want[o.JobID] || state(o.JobID) != want[o.JobID] {
			t.Fatalf("%s: %+v, state %s", o.JobID, o, state(o.JobID))
		}
		if o.To == "cancel_pending" {
			if cancelID != "" && o.CancelID != cancelID {
				t.Fatal("two CANCELs for one device")
			}
			cancelID = o.CancelID
		}
	}
	// One CANCEL for the device, both pending jobs, signed by a job key of the POLICY, schema-valid.
	var env []byte
	if err := f.DB.QueryRow("SELECT envelope FROM cancels WHERE cancel_id = ?", cancelID).Scan(&env); err != nil {
		t.Fatal(err)
	}
	o, code, err := envelope.Open(env, f.Installation)
	if code != refusal.OK {
		t.Fatal(code, err)
	}
	var cp payload.Cancel
	if code, path, err := o.DecodeChecked(&cp); code != refusal.OK || o.Env.Type != "CANCEL" {
		t.Fatal(code, path, err, o.Env.Type)
	}
	pol, _ := db.CurrentPolicy(ctx, f.DB)
	if len(o.ValidKeys(policy.JobKeysAt(pol, cp.IssuedAt))) != 1 || cp.DeviceID != f.DeviceID || len(cp.JobIDs) != 2 {
		t.Fatalf("CANCEL %+v", cp)
	}
	var audited int
	f.DB.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action = 'job.state' AND actor = 'admin:alice'
		AND JSON_EXTRACT(data, '$.reason') = 'wrong task'`).Scan(&audited)
	if audited != 4 {
		t.Fatalf("%d audited cancels, want 4", audited)
	}
	// A second cancel leaves cancel_pending as it is.
	if outs, _ := c.CancelJobs(ctx, []string{queued}, "admin:alice", ""); outs[0].To != "cancel_pending" || outs[0].Note == "" {
		t.Fatalf("again: %+v", outs)
	}
	if _, err := c.CancelJobs(ctx, []string{"01a00000-0000-7000-8000-000000000000"}, "admin:alice", ""); !errors.Is(err, jobs.ErrNoJob) {
		t.Fatalf("unknown job: %v", err)
	}
	// A queued RESULT doesn't move it back; RESULT cancelled ends it; a started job's own final RESULT ends the other.
	adv(delivered, "queued")
	if state(delivered) != "cancel_pending" {
		t.Fatalf("queued RESULT moved a cancel_pending job: %s", state(delivered))
	}
	adv(delivered, "cancelled")
	adv(queued, "finished")
	if state(delivered) != "cancelled" || state(queued) != "finished" {
		t.Fatal(state(delivered), state(queued))
	}

	// Deliverable: a job cancelled after the work response was built isn't sent.
	late := mk()
	c.CancelJobs(ctx, []string{late}, "admin:alice", "")
	var ok map[string]bool
	db.Tx(ctx, f.DB, func(tx *sql.Tx) error { ok, err = jobs.Deliverable(ctx, tx, []string{late, mk()}); return err })
	if ok[late] || len(ok) != 2 {
		t.Fatalf("deliverable %v", ok)
	}

	// The sweep: cancel_pending past not_after + tol + timeout + 1 h is lost.
	stuck := mk()
	deliver(stuck)
	c.CancelJobs(ctx, []string{stuck}, "admin:alice", "")
	if _, err := jobs.Sweep(ctx, f.DB, time.Now().Unix()+3600+300+60+3600+1); err != nil || state(stuck) != "lost" {
		t.Fatalf("sweep: %v %s", err, state(stuck))
	}

	// Batch: its jobs and the batch.
	b, err := f.Creator.CreateBatch(ctx, jobs.BatchRequest{Request: jobs.Request{TaskDigest: f.Tasks["lab.priv"], CreatedBy: "test"}, DeviceIDs: []string{f.DeviceID}})
	if err != nil {
		t.Fatal(err)
	}
	outs, err = c.CancelBatch(ctx, b.ID, "admin:alice", "not needed")
	var bs string
	f.DB.QueryRow("SELECT state FROM batches WHERE batch_id = ?", b.ID).Scan(&bs)
	if err != nil || len(outs) != 1 || outs[0].To != "cancelled" || bs != "cancelled" {
		t.Fatalf("batch: %+v %v %s", outs, err, bs)
	}
}
