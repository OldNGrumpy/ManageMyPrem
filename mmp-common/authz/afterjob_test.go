// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package authz

import (
	"testing"

	"mmp/common/internal/vectors"
	"mmp/common/payload"
	"mmp/common/refusal"
)

// TestAfterJobVectors runs the after_job set (N232; reference ref.after_job): ok, wait (E_WINDOW) or E_AFTER_JOB.
func TestAfterJobVectors(t *testing.T) {
	for _, c := range vectors.Load(t, "after_job") {
		var in struct {
			AfterJob payload.AfterJob `json:"after_job"`
			Journal  map[string]struct {
				Digest  string `json:"digest"`
				State   string `json:"state"`
				Outcome string `json:"outcome"`
			} `json:"journal"`
		}
		vectors.Must(t, c.Input, &in)
		var exp struct {
			Result string `json:"result"`
		}
		vectors.Must(t, c.Expect, &exp)
		e, known := in.Journal[in.AfterJob.JobID]
		code, _ := AfterJob(&in.AfterJob, JournalEntry{e.Digest, e.State, e.Outcome}, known)
		got := map[refusal.Code]string{refusal.OK: "ok", refusal.Window: "wait", refusal.AfterJob: "E_AFTER_JOB"}[code]
		if got != exp.Result {
			t.Errorf("%s: %s (%q), want %s", c.Name, got, code, exp.Result)
		}
	}
}
