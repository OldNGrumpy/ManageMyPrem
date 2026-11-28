// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui_test

import (
	"net/url"
	"regexp"
	"strings"
	"testing"

	"mmp/server/internal/jobs"
)

var resumeLink = regexp.MustCompile(`data-back="/resume/([0-9a-f-]{36})"`)

// N301, N357: cancelling a job or a whole batch in the GUI needs a step-up when the sign-in is older than 5 minutes.
// The refused cancel is kept as a pending action (N336): after the step-up the resume page names it, and its button
// cancels (audited). The batch button is on the job page of a batch job.
func TestCancelStepUp(t *testing.T) {
	w := newWorld(t)
	admin := w.user("olle", "both", "admin")
	b := w.signedIn(admin)
	bt, err := w.f.Creator.CreateBatch(w.ctx, jobs.BatchRequest{Request: jobs.Request{TaskDigest: w.f.Tasks["lab.uptime"], CreatedBy: "test"},
		DeviceIDs: []string{w.f.DeviceID}})
	if err != nil {
		t.Fatal(err)
	}
	batchJob := bt.JobIDs[0]
	job, _, err := w.f.Creator.Create(w.ctx, jobs.Request{TaskDigest: w.f.Tasks["lab.uptime"], DeviceID: w.f.DeviceID, CreatedBy: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if _, body := b.get("/jobs/" + batchJob); !strings.Contains(body, `action="/batches/`+bt.ID+`/cancel"`) {
		t.Fatal("no batch cancel button on the job page")
	}
	w.f.DB.Exec("UPDATE sessions SET auth_at = auth_at - 600 WHERE user_id = ?", admin.id)
	pending := map[string]string{}
	for _, p := range []string{"/jobs/" + job + "/cancel", "/batches/" + bt.ID + "/cancel"} {
		resp, body := b.post(p, url.Values{"reason": {"stale"}, "job": {batchJob}}, nil, false)
		m := resumeLink.FindStringSubmatch(body)
		if resp.StatusCode != 403 || !strings.Contains(body, "Confirm it") || m == nil {
			t.Fatalf("%s with a stale sign-in: %d, pending action %v\n%s", p, resp.StatusCode, m, body)
		}
		if !strings.Contains(body, "your last sign-in was 10 min ago (limit 5 min)") || !strings.Contains(body, "you confirm the action once more") {
			t.Fatalf("%s: step-up page wording\n%s", p, body)
		}
		pending[p] = m[1]
	}
	state := func(id string) (st string) {
		w.f.DB.QueryRow("SELECT state FROM jobs WHERE job_id = ?", id).Scan(&st)
		return
	}
	if state(job) == "cancelled" || state(batchJob) == "cancelled" {
		t.Fatalf("cancelled without step-up: %s %s", state(job), state(batchJob))
	}
	if c := b.stepUp(admin); c != 200 {
		t.Fatalf("step-up: %d", c)
	}
	// The job: the resume page says what it does; its button cancels.
	id := pending["/jobs/"+job+"/cancel"]
	if r, body := b.get("/resume/" + id); r.StatusCode != 200 || !strings.Contains(body, "Cancel job "+job+" (lab.uptime") {
		t.Fatalf("resume page of the job cancel: %d\n%s", r.StatusCode, body)
	}
	b.post("/resume/"+id, nil, nil, false)
	if state(job) != "cancelled" {
		t.Fatalf("job after resume: %s", state(job))
	}
	var n int
	w.f.DB.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action = 'job.state' AND object_ref = ? AND actor = ?
		AND JSON_UNQUOTE(JSON_EXTRACT(data, '$.to')) = 'cancelled'`, job, "user:"+admin.id).Scan(&n)
	if n != 1 {
		t.Fatalf("job cancel audited %d times", n)
	}
	if r, _ := b.post("/resume/"+id, nil, nil, false); r.StatusCode != 410 {
		t.Fatalf("second resume: %d", r.StatusCode)
	}
	// The batch.
	id = pending["/batches/"+bt.ID+"/cancel"]
	if r, body := b.get("/resume/" + id); r.StatusCode != 200 || !strings.Contains(body, "Cancel batch "+bt.ID) {
		t.Fatalf("resume page of the batch cancel: %d\n%s", r.StatusCode, body)
	}
	b.post("/resume/"+id, nil, nil, false)
	var bs string
	w.f.DB.QueryRow("SELECT state FROM batches WHERE batch_id = ?", bt.ID).Scan(&bs)
	if state(batchJob) != "cancelled" || bs != "cancelled" {
		t.Fatalf("after batch cancel: job %s, batch %s", state(batchJob), bs)
	}
	w.f.DB.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'batch.cancel' AND actor = ?", "user:"+admin.id).Scan(&n)
	if n != 1 {
		t.Fatalf("batch.cancel audited %d times", n)
	}
}
