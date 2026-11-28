// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows

package executor

import (
	"testing"

	"mmp/common/envelope"
	"mmp/common/payload"
	"mmp/common/refusal"
)

// N232: a job with after_job starts only after the named job finished in this executor's journal; delivered first,
// it waits; naming a job that failed, or another digest, it is refused E_AFTER_JOB.
func TestAfterJob(t *testing.T) {
	r := newRig(t)
	ds := r.catalog(1, script("lab.first", "sleep 1; echo first", "text", 30), script("lab.second", "echo second", "text", 30),
		script("lab.fails", "exit 1", "text", 30))
	digestOf := func(env []byte) string {
		o, _, err := envelope.Open(env, inst)
		if err != nil {
			t.Fatal(err)
		}
		return o.DigestString()
	}
	first, fj := r.job(ds[0], nil)
	second, sj := r.job(ds[1], func(j *payload.Job) { j.AfterJob = &payload.AfterJob{JobID: fj.JobID, JobDigest: digestOf(first)} })
	// The follow-up arrives first and waits (queued, nothing started) until its first job finished.
	if resp := r.submit(second); !resp.Accepted || resp.State != "queued" {
		t.Fatalf("second: %+v", resp)
	}
	if resp := r.submit(first); !resp.Accepted {
		t.Fatalf("first: %+v", resp)
	}
	f := r.results(fj.JobID, "finished")
	s := r.results(sj.JobID, "finished")
	if *s[len(s)-1].StartedAt < *f[len(f)-1].FinishedAt {
		t.Fatalf("second started %d before the first finished %d", *s[len(s)-1].StartedAt, *f[len(f)-1].FinishedAt)
	}
	// After a failed job: refused at start.
	failed, xj := r.job(ds[2], nil)
	r.submit(failed)
	r.results(xj.JobID, "failed")
	third, tj := r.job(ds[1], func(j *payload.Job) { j.AfterJob = &payload.AfterJob{JobID: xj.JobID, JobDigest: digestOf(failed)} })
	r.submit(third)
	if res := r.results(tj.JobID, "refused"); res[len(res)-1].RefusalCode != string(refusal.AfterJob) {
		t.Fatalf("after a failed job: %+v", res[len(res)-1])
	}
	// Naming the finished job with another digest: refused.
	fourth, qj := r.job(ds[1], func(j *payload.Job) { j.AfterJob = &payload.AfterJob{JobID: fj.JobID, JobDigest: digestOf(second)} })
	r.submit(fourth)
	if res := r.results(qj.JobID, "refused"); res[len(res)-1].RefusalCode != string(refusal.AfterJob) {
		t.Fatalf("another digest: %+v", res[len(res)-1])
	}
	// Naming itself: refused at intake (E_SCHEMA).
	self, _ := r.job(ds[1], func(j *payload.Job) { j.AfterJob = &payload.AfterJob{JobID: j.JobID, JobDigest: digestOf(first)} })
	if resp := r.submit(self); resp.Accepted || resp.Refusal != string(refusal.Schema) {
		t.Fatalf("self reference: %+v", resp)
	}
}
