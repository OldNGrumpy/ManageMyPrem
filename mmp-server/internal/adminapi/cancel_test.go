// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package adminapi_test

import (
	"testing"

	"mmp/common/testauthn"
	"mmp/server/internal/fixture"
	"mmp/server/internal/jobs"
)

// N301: job and batch cancel through the admin API: run on the task and devices, a sign-in within 5 minutes,
// audited; a session without run, or a stale one, is refused (and the refusal audited).
func TestCancelAPI(t *testing.T) {
	var err error
	if ca, err = testauthn.NewTestCA(); err != nil {
		t.Fatal(err)
	}
	change := fixture.Script("lab.change", "true\n", "text")
	change.Risk = "change"
	w := newWorld(t, change)
	w.api.Signer = w.f.JobKey
	op := w.user("olle", "login", "operator")
	nobody := w.user("nils", "login")

	id, _, err := w.f.Creator.Create(w.ctx, jobs.Request{DeviceID: w.f.DeviceID, TaskDigest: w.f.Tasks["lab.uptime"], CreatedBy: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nobody.c.CancelJob(id, "no"); code(err) != "E_FORBIDDEN" {
		t.Errorf("cancel without run: %v", err)
	}
	if _, err := op.c.CancelJob("01a20000-0000-7000-8000-00000000dead", ""); code(err) != "E_NOT_FOUND" {
		t.Errorf("unknown job: %v", err)
	}
	w.f.DB.Exec("UPDATE sessions SET auth_at = auth_at - 600 WHERE user_id = ?", op.id)
	if _, err := op.c.CancelJob(id, "stale"); code(err) != "E_STEP_UP_REQUIRED" {
		t.Errorf("stale session: %v", err)
	}
	w.f.DB.Exec("UPDATE sessions SET auth_at = auth_at + 600 WHERE user_id = ?", op.id)
	outs, err := op.c.CancelJob(id, "test cancel")
	if err != nil || len(outs) != 1 || outs[0].From != "ready" || outs[0].To != "cancelled" {
		t.Fatalf("cancel: %v %+v", err, outs)
	}
	var st string
	w.f.DB.QueryRow("SELECT state FROM jobs WHERE job_id = ?", id).Scan(&st)
	if st != "cancelled" {
		t.Errorf("job state %s", st)
	}
	// A batch of two jobs on the device (the change task needs no approval here, so CreateBatch's jobs wait for one).
	b, err := w.f.Creator.CreateBatch(w.ctx, jobs.BatchRequest{Request: jobs.Request{TaskDigest: w.f.Tasks["lab.change"], CreatedBy: "test"},
		DeviceIDs: []string{w.f.DeviceID}})
	if err != nil {
		t.Fatal(err)
	}
	outs, err = op.c.CancelBatch(b.ID, "test batch cancel")
	if err != nil || len(outs) != 1 || outs[0].To != "cancelled" {
		t.Fatalf("batch cancel: %v %+v", err, outs)
	}
	var n int
	w.f.DB.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action IN ('job.state', 'batch.cancel') AND actor = ?", "user:"+op.id).Scan(&n)
	if n < 3 {
		t.Errorf("audit rows for the cancels: %d", n)
	}
	w.f.DB.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'access.denied' AND actor = ?", "user:"+op.id).Scan(&n)
	if n != 1 {
		t.Errorf("audited step-up refusals: %d", n)
	}
	w.api.Signer = nil
	if _, err := op.c.CancelJob(id, ""); code(err) != "E_NO_JOB_KEY" {
		t.Errorf("no job key: %v", err)
	}
}
