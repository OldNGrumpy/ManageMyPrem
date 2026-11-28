// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package adminapi

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"time"

	"mmp/common/ids"
	"mmp/server/internal/audit"
	"mmp/server/internal/authn"
	"mmp/server/internal/db"
	"mmp/server/internal/jobs"
)

// Job and batch cancel (LLD Server 7.7, 12.1; N301, slice 12): the admin API form of mmp-admin job cancel and
// batch cancel (N296). Permission run on the task and every device (8.2, at the session's level, N333), and a
// step-up (a WebAuthn sign-in within 5 minutes), as for the GUI's cancel button. Each cancel is audited by the
// canceller (job.state, batch.cancel); a refusal is audited as access.denied.

type cancelRequest struct {
	Reason string `json:"reason"`
}

type cancelResponse struct {
	Outcomes []jobs.CancelOutcome `json:"outcomes"`
}

// jobTargets returns the task ID and the devices of a job or of every job of a batch.
func jobTargets(ctx context.Context, q db.Querier, where string, id string) (string, []string, error) {
	rows, err := q.QueryContext(ctx, "SELECT j.task_digest, j.device_id FROM jobs j WHERE "+where, id)
	if err != nil {
		return "", nil, err
	}
	defer rows.Close()
	var digest string
	var devs []string
	for rows.Next() {
		var d, dev string
		if err := rows.Scan(&d, &dev); err != nil {
			return "", nil, err
		}
		digest = d // a batch holds one task per Merkle root, or a follow-up task (N222); both checked below
		devs = append(devs, dev)
	}
	if err := rows.Err(); err != nil {
		return "", nil, err
	}
	if len(devs) == 0 {
		return "", nil, db.ErrNotFound
	}
	task, err := taskIDOf(ctx, q, digest)
	return task, devs, err
}

func (s *Server) cancel(w http.ResponseWriter, r *http.Request, se *authn.Session, batch bool) {
	ctx := r.Context()
	id := r.PathValue("id")
	if !ids.ValidUUIDv7(id) {
		writeErr(w, http.StatusNotFound, "E_NOT_FOUND", "not a job or batch ID")
		return
	}
	var req cancelRequest
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "E_REQUEST", err.Error())
		return
	}
	if len(req.Reason) > 200 {
		writeErr(w, http.StatusBadRequest, "E_REQUEST", "reason longer than 200 characters")
		return
	}
	where := "j.job_id = ?"
	if batch {
		where = "j.batch_id = ?"
	}
	// Every task of the batch (a reboot follow-up has its own) must be allowed on every device.
	rows, err := s.DB.QueryContext(ctx, "SELECT DISTINCT j.task_digest FROM jobs j WHERE "+where, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	var digests []string
	for rows.Next() {
		var d string
		rows.Scan(&d)
		digests = append(digests, d)
	}
	rows.Close()
	_, devs, err := jobTargets(ctx, s.DB, where, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	for _, d := range digests {
		task, err := taskIDOf(ctx, s.DB, d)
		if err != nil {
			s.fail(w, err)
			return
		}
		if !s.allowed(w, r, se, task, devs) {
			return
		}
	}
	if !se.StepUp(time.Now().Unix()) {
		db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
			return audit.Append(ctx, tx, "user:"+se.UserID, "access.denied", r.URL.Path, map[string]any{"reason": "step-up required for cancel"})
		})
		writeErr(w, http.StatusForbidden, "E_STEP_UP_REQUIRED", fmt.Sprintf("cancel needs a WebAuthn sign-in within the last %d s", authn.StepUpWindow))
		return
	}
	if s.Signer == nil {
		writeErr(w, http.StatusServiceUnavailable, "E_NO_JOB_KEY", "this server process has no job key (keys.job_credential or keys.job)")
		return
	}
	c := &jobs.Canceller{DB: s.DB, Signer: s.Signer, InstallationID: s.InstallationID, Now: time.Now}
	var outs []jobs.CancelOutcome
	if batch {
		outs, err = c.CancelBatch(ctx, id, "user:"+se.UserID, req.Reason)
	} else {
		outs, err = c.CancelJobs(ctx, []string{id}, "user:"+se.UserID, req.Reason)
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cancelResponse{Outcomes: outs})
}

func (s *Server) jobCancel(w http.ResponseWriter, r *http.Request, se *authn.Session) {
	s.cancel(w, r, se, false)
}

func (s *Server) batchCancel(w http.ResponseWriter, r *http.Request, se *authn.Session) {
	s.cancel(w, r, se, true)
}
