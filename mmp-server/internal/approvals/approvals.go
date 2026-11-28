// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package approvals collects approvals (LLD Server 7.4): the pending requests, the request bundles mmp-approve
// verifies (package mmp/common/approval), and the submission of APPROVAL and DEVICE_RECORD signatures. The server
// verifies an approval exactly as the executor will (authz.VerifyApprovals over envelope.VerifyWebAuthn), against
// the current POLICY.approvers only, never the login registry (HLD R217), refuses what an executor would refuse with
// the same code, stores it, keeps the central sign counters (7.5), and moves the jobs to ready once their approvals
// are complete. Slice 10: STANDING_APPROVAL drafts are requests too; each approver's signature is verified and merged
// into the stored envelope, which becomes active at the threshold of Common 4.3 (LLD Server 7.6).
package approvals

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"mmp/common/approval"
	"mmp/common/authz"
	"mmp/common/envelope"
	"mmp/common/payload"
	"mmp/common/refusal"
	"mmp/server/internal/alerts"
	"mmp/server/internal/audit"
	"mmp/server/internal/db"
	"mmp/server/internal/jobs"
	"mmp/server/internal/publish"
	"mmp/server/internal/standingstore"
)

// Service collects approvals for one installation.
type Service struct {
	DB             *sql.DB
	InstallationID string
	Importer       *publish.Importer
	Now            func() time.Time
}

func (s *Service) now() int64 {
	if s.Now == nil {
		return time.Now().Unix()
	}
	return s.Now().Unix()
}

// RefusedError is a refusal with the Common 12 code an executor would give.
type RefusedError struct {
	Code refusal.Code
	Err  error
}

func (e *RefusedError) Error() string { return fmt.Sprintf("%s: %v", e.Code, e.Err) }

func refused(code refusal.Code, f string, a ...any) error {
	return &RefusedError{code, fmt.Errorf(f, a...)}
}

// ErrNotFound: no pending request with this ID.
var ErrNotFound = errors.New("approvals: no such pending request")

// Request is one pending request in the list.
type Request struct {
	ID            string `json:"id"`
	Kind          string `json:"kind"` // job, batch, device_record
	Jobs          int    `json:"jobs,omitempty"`
	TaskDigest    string `json:"task_digest,omitempty"`
	DeviceID      string `json:"device_id,omitempty"`
	OutsideWindow bool   `json:"outside_window,omitempty"`
	CreatedBy     string `json:"created_by"`
	Approvals     int    `json:"approvals"`
	// Description: the task and device of a job, the rollout and ring (or task) of a batch, the device of a record,
	// the purpose of a standing approval.
	Description string `json:"description,omitempty"`
}

// List returns the pending requests: single approval-mode jobs and batches awaiting approval, and DEVICE_RECORD
// drafts.
func (s *Service) List(ctx context.Context) ([]Request, error) {
	out := []Request{}
	q := func(query string, scan func(*sql.Rows) (Request, error)) error {
		rows, err := s.DB.QueryContext(ctx, query)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scan(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	}
	err := q(`SELECT j.job_id, j.task_digest, j.device_id, j.outside_window, j.created_by,
		(SELECT COUNT(*) FROM approvals a WHERE a.subject = j.digest),
		CONCAT(COALESCE(CONCAT(ci.item_id, ' ', ci.version), j.task_digest), ' on ', COALESCE(d.hostname_reported, j.device_id))
		FROM jobs j LEFT JOIN catalog_items ci ON ci.digest = j.task_digest LEFT JOIN devices d ON d.device_id = j.device_id
		WHERE j.state = 'awaiting_approval' AND j.batch_id IS NULL ORDER BY j.created_at`, func(r *sql.Rows) (Request, error) {
		x := Request{Kind: approval.KindJob, Jobs: 1}
		return x, r.Scan(&x.ID, &x.TaskDigest, &x.DeviceID, &x.OutsideWindow, &x.CreatedBy, &x.Approvals, &x.Description)
	})
	if err == nil {
		err = q(`SELECT b.batch_id, b.task_digest, b.count, b.outside_window, b.requested_by,
			(SELECT COUNT(*) FROM approvals a WHERE a.subject = b.root),
			CONCAT(IF(ro.name IS NULL, '', CONCAT('rollout ', ro.name, ' ring ', rr.ring, ': ')), COALESCE(CONCAT(ci.item_id, ' ', ci.version), b.task_digest))
			FROM batches b LEFT JOIN catalog_items ci ON ci.digest = b.task_digest LEFT JOIN rollout_rings rr ON rr.batch_id = b.batch_id
			LEFT JOIN rollouts ro ON ro.rollout_id = rr.rollout_id WHERE b.state = 'awaiting_approval' ORDER BY b.created_at`,
			func(r *sql.Rows) (Request, error) {
				x := Request{Kind: approval.KindBatch}
				return x, r.Scan(&x.ID, &x.TaskDigest, &x.Jobs, &x.OutsideWindow, &x.CreatedBy, &x.Approvals, &x.Description)
			})
	}
	if err == nil {
		err = q(`SELECT r.device_id, r.created_by, CONCAT('device record of ', COALESCE(d.hostname_reported, r.device_id))
			FROM device_record_drafts r LEFT JOIN devices d ON d.device_id = r.device_id WHERE r.state = 'pending' ORDER BY r.created_at`, func(r *sql.Rows) (Request, error) {
			x := Request{Kind: approval.KindDeviceRecord}
			err := r.Scan(&x.ID, &x.CreatedBy, &x.Description)
			x.DeviceID = x.ID
			return x, err
		})
	}
	if err == nil {
		err = q(`SELECT standing_id, created_by, JSON_LENGTH(approvers), purpose FROM standing_approvals WHERE state = 'pending' ORDER BY created_at`,
			func(r *sql.Rows) (Request, error) {
				x := Request{Kind: approval.KindStanding}
				return x, r.Scan(&x.ID, &x.CreatedBy, &x.Approvals, &x.Description)
			})
	}
	return out, err
}

func (s *Service) envelopes(ctx context.Context, query string, args ...any) ([]json.RawMessage, error) {
	rows, err := s.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []json.RawMessage{}
	for rows.Next() {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *Service) latestRecords(ctx context.Context, devices []string) ([]json.RawMessage, error) {
	var out []json.RawMessage
	for _, d := range devices {
		recs, err := s.envelopes(ctx, "SELECT envelope FROM device_records WHERE device_id = ? ORDER BY record_version DESC LIMIT 1", d)
		if err != nil {
			return nil, err
		}
		out = append(out, recs...)
	}
	return out, nil
}

// Bundle builds the request bundle for mmp-approve (7.4): jobs with proofs, the POLICY chain from version 1, the
// newest BASELINE and CATALOG, the tasks, the targets' DEVICE_RECORDs, the approvals given so far; or the
// DEVICE_RECORD payload waiting for a signature.
func (s *Service) Bundle(ctx context.Context, id string) (*approval.Bundle, error) {
	b := &approval.Bundle{Format: approval.Format, RequestID: id, InstallationID: s.InstallationID}
	var err error
	if b.Policies, err = s.envelopes(ctx, "SELECT envelope FROM trust_objects WHERE type = 'POLICY' ORDER BY version"); err != nil {
		return nil, err
	}
	// A DEVICE_RECORD draft?
	var rec []byte
	err = s.DB.QueryRowContext(ctx, "SELECT payload FROM device_record_drafts WHERE device_id = ? AND state = 'pending' ORDER BY record_version DESC LIMIT 1", id).Scan(&rec)
	if err == nil {
		b.Kind, b.Record = approval.KindDeviceRecord, rec
		b.DeviceRecords, err = s.latestRecords(ctx, []string{id})
		return b, err
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	// A STANDING_APPROVAL waiting for signatures?
	if sr, err := standingstore.Get(ctx, s.DB, id); err == nil && sr.State == "pending" {
		return s.standingBundle(ctx, b, sr)
	} else if err != nil && !errors.Is(err, standingstore.ErrNotFound) {
		return nil, err
	}
	type jrow struct {
		env           []byte
		task, device  string
		proof         []byte
		outsideWindow bool
	}
	var jobs []jrow
	subject := ""
	var batchRoot string
	var batchCount int
	var bOutside bool
	err = s.DB.QueryRowContext(ctx, "SELECT root, count, outside_window, requested_by FROM batches WHERE batch_id = ? AND state = 'awaiting_approval'", id).
		Scan(&batchRoot, &batchCount, &bOutside, &b.RequestedBy)
	switch {
	case err == nil:
		b.Kind, b.Batch, b.OutsideWindow, subject = approval.KindBatch, &approval.Batch{BatchID: id, Root: batchRoot, Count: batchCount}, bOutside, batchRoot
		rows, err := s.DB.QueryContext(ctx, `SELECT j.envelope, j.task_digest, j.device_id, p.proof, j.outside_window FROM jobs j
			JOIN batch_proofs p ON p.job_id = j.job_id WHERE j.batch_id = ? ORDER BY p.idx`, id)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var r jrow
			if err := rows.Scan(&r.env, &r.task, &r.device, &r.proof, &r.outsideWindow); err != nil {
				rows.Close()
				return nil, err
			}
			jobs = append(jobs, r)
		}
		rows.Close()
	case errors.Is(err, sql.ErrNoRows):
		var r jrow
		err := s.DB.QueryRowContext(ctx, `SELECT envelope, task_digest, device_id, outside_window, digest, created_by FROM jobs
			WHERE job_id = ? AND state = 'awaiting_approval' AND batch_id IS NULL`, id).Scan(&r.env, &r.task, &r.device, &r.outsideWindow, &subject, &b.RequestedBy)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		if err != nil {
			return nil, err
		}
		b.Kind, b.OutsideWindow = approval.KindJob, r.outsideWindow
		jobs = append(jobs, r)
	default:
		return nil, err
	}
	var tasks, devices []string
	for _, j := range jobs {
		bj := approval.Job{Job: j.env}
		if j.proof != nil {
			if err := json.Unmarshal(j.proof, &bj.Proof); err != nil {
				return nil, err
			}
		}
		b.Jobs = append(b.Jobs, bj)
		if !slices.Contains(tasks, j.task) {
			tasks = append(tasks, j.task)
		}
		if !slices.Contains(devices, j.device) {
			devices = append(devices, j.device)
		}
	}
	for _, t := range tasks {
		env, err := s.envelopes(ctx, "SELECT envelope FROM catalog_items WHERE digest = ?", t)
		if err != nil {
			return nil, err
		}
		b.Tasks = append(b.Tasks, env...)
	}
	if b.DeviceRecords, err = s.latestRecords(ctx, devices); err != nil {
		return nil, err
	}
	if _, env, err := db.Latest(ctx, s.DB, "BASELINE"); err != nil {
		return nil, err
	} else if env != nil {
		b.Baseline = env
	}
	if _, env, err := db.Latest(ctx, s.DB, "CATALOG"); err != nil {
		return nil, err
	} else if env != nil {
		b.Catalog = env
	}
	b.Approvals, err = s.envelopes(ctx, "SELECT envelope FROM approvals WHERE subject = ? ORDER BY created_at, approval_id", subject)
	return b, err
}

// Result of a submission.
type Result struct {
	Type       string `json:"type"`
	Digest     string `json:"digest"`
	Complete   bool   `json:"complete"`             // the subject's approvals are complete
	JobsReady  int    `json:"jobs_ready,omitempty"` // jobs moved to ready by this submission
	Incomplete string `json:"incomplete,omitempty"` // why the jobs still wait (e.g. E_APPROVAL_MISSING in hardened mode)
}

func (s *Service) revoked(ctx context.Context) func(string) bool {
	return func(keyID string) bool {
		var n int
		s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM revoked WHERE kind = 'approver_key' AND ref = ?", keyID).Scan(&n)
		return n > 0
	}
}

// Submit takes a signed APPROVAL or DEVICE_RECORD from user (the signed-in approver, LLD Server 12.1).
func (s *Service) Submit(ctx context.Context, raw []byte, userID string) (*Result, error) {
	o, code, err := envelope.Open(raw, s.InstallationID)
	if code != refusal.OK {
		return nil, &RefusedError{code, err}
	}
	switch o.Env.Type {
	case "APPROVAL":
		return s.approval(ctx, raw, o, userID)
	case "DEVICE_RECORD":
		return s.record(ctx, raw, o, userID)
	case "STANDING_APPROVAL":
		return s.standing(ctx, raw, o, userID)
	}
	return nil, refused(refusal.Envelope, "%s is not submitted here", o.Env.Type)
}

func (s *Service) record(ctx context.Context, raw []byte, o *envelope.Opened, userID string) (*Result, error) {
	pol, err := db.CurrentPolicy(ctx, s.DB)
	if err != nil || pol == nil {
		return nil, refused(refusal.SigThreshold, "no POLICY")
	}
	out := o.VerifyWebAuthn(pol.Approvers, pol.ApprovalRules.WebAuthn(), nil)
	mine := false
	for _, k := range out.ValidKeys {
		for _, a := range pol.Approvers {
			if a.KeyID == k && a.UserID == userID {
				mine = true
			}
		}
	}
	if !mine {
		return nil, refused(refusal.ApprovalInvalid, "no valid device_record signature by the signed-in approver")
	}
	res, err := s.Importer.Import(ctx, raw, "user:"+userID)
	if err != nil {
		var re *publish.RefusedError
		if errors.As(err, &re) {
			return nil, &RefusedError{re.Code, re.Err}
		}
		return nil, err
	}
	var r payload.DeviceRecord
	o.Decode(&r)
	if _, err := s.DB.ExecContext(ctx, "UPDATE device_record_drafts SET state = 'signed' WHERE device_id = ? AND record_version = ?", r.DeviceID, r.RecordVersion); err != nil {
		return nil, err
	}
	return &Result{Type: "DEVICE_RECORD", Digest: res.Digest, Complete: true}, nil
}

type subject struct {
	kind          string // job / batch
	value         string // job digest or batch root
	batchID       string
	outsideWindow bool
	jobs          []subjectJob
}

type subjectJob struct {
	id, device string
	raw, proof []byte
}

func (s *Service) resolve(ctx context.Context, q db.Querier, a *payload.Approval) (*subject, error) {
	sub := &subject{}
	var state string
	if a.Subject.JobDigest != "" {
		var j subjectJob
		err := q.QueryRowContext(ctx, `SELECT job_id, device_id, envelope, state, outside_window FROM jobs WHERE digest = ? AND mode = 'approval'
			AND batch_id IS NULL FOR UPDATE`, a.Subject.JobDigest).Scan(&j.id, &j.device, &j.raw, &state, &sub.outsideWindow)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, refused(refusal.ApprovalInvalid, "no approval-mode job with digest %s", a.Subject.JobDigest)
		}
		if err != nil {
			return nil, err
		}
		sub.kind, sub.value, sub.jobs = "job", a.Subject.JobDigest, []subjectJob{j}
	} else {
		var count int
		err := q.QueryRowContext(ctx, "SELECT batch_id, count, state, outside_window FROM batches WHERE root = ? FOR UPDATE", a.Subject.BatchRoot).
			Scan(&sub.batchID, &count, &state, &sub.outsideWindow)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, refused(refusal.ApprovalInvalid, "no sealed batch with root %s", a.Subject.BatchRoot)
		}
		if err != nil {
			return nil, err
		}
		if int64(count) != a.Subject.Count {
			return nil, refused(refusal.ApprovalInvalid, "batch count %d, approval says %d", count, a.Subject.Count)
		}
		rows, err := q.QueryContext(ctx, `SELECT j.job_id, j.device_id, j.envelope, p.proof FROM jobs j JOIN batch_proofs p ON p.job_id = j.job_id
			WHERE j.batch_id = ? ORDER BY p.idx`, sub.batchID)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var j subjectJob
			if err := rows.Scan(&j.id, &j.device, &j.raw, &j.proof); err != nil {
				rows.Close()
				return nil, err
			}
			sub.jobs = append(sub.jobs, j)
		}
		rows.Close()
		sub.kind, sub.value = "batch", a.Subject.BatchRoot
	}
	if state != "awaiting_approval" {
		return nil, refused(refusal.ApprovalInvalid, "the %s is %s, not awaiting approval", sub.kind, state)
	}
	return sub, nil
}

func (s *Service) approval(ctx context.Context, raw []byte, o *envelope.Opened, userID string) (*Result, error) {
	now := s.now()
	pol, err := db.CurrentPolicy(ctx, s.DB)
	if err != nil || pol == nil {
		return nil, refused(refusal.SigThreshold, "no POLICY")
	}
	counters := map[string]uint32{}
	for _, sg := range o.Env.Sigs {
		var c int64
		s.DB.QueryRowContext(ctx, "SELECT max_sign_count FROM credential_counters WHERE key_id = ?", sg.KeyID).Scan(&c)
		counters[sg.KeyID] = uint32(c)
	}
	// Common 4.5 step 4 and 6.2 against the current POLICY.approvers (never the login registry, R217). A sign-in
	// assertion presented as an approval fails here: its challenge is LoginChallenge, not this digest (R215).
	out := o.VerifyWebAuthn(pol.Approvers, pol.ApprovalRules.WebAuthn(), counters)
	if out.Code != refusal.OK {
		return nil, &RefusedError{out.Code, out.Err}
	}
	var a payload.Approval
	if code, path, err := o.DecodeChecked(&a); code != refusal.OK {
		return nil, refused(refusal.ApprovalInvalid, "%s at %s: %v", code, path, err)
	}
	res := out.Entries[0].Result
	if a.UserID != userID {
		return nil, refused(refusal.ApprovalInvalid, "the approval is by user %s, the session is %s", a.UserID, userID)
	}
	if s.revoked(ctx)(res.KeyID) {
		return nil, refused(refusal.ApprovalInvalid, "approver key %s is revoked", res.KeyID)
	}
	if now > a.ExpiresAt {
		return nil, refused(refusal.ApprovalExpired, "expired at %d", a.ExpiresAt)
	}
	if max := pol.ApprovalRules.ApprovalMaxAgeS; max > 0 && a.ExpiresAt-a.CreatedAt > max {
		return nil, refused(refusal.ApprovalExpired, "lives longer than approval_max_age_s")
	}
	if a.CreatedAt > now+pol.Time.ToleranceS {
		return nil, refused(refusal.ApprovalInvalid, "created in the future")
	}
	result := &Result{Type: "APPROVAL", Digest: o.DigestString()}
	err = db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
		sub, err := s.resolve(ctx, tx, &a)
		if err != nil {
			return err
		}
		// D25: outside_window only for jobs created with the option, and then the approval must carry it.
		ow := a.OutsideWindow != nil && *a.OutsideWindow
		if ow && !sub.outsideWindow {
			return refused(refusal.ApprovalInvalid, "outside_window, but the jobs weren't created with the outside-window option")
		}
		if a.Role == "approve" && sub.outsideWindow && !ow {
			return refused(refusal.ApprovalInvalid, "the jobs run outside the maintenance window; the approval must carry outside_window")
		}
		// N297: refused when a change/privileged job can no longer start in a maintenance window of its device before
		// its not_after (its executor would refuse it with E_START_MARGIN); the message names the next window.
		for _, j := range sub.jobs {
			w, err := jobs.CheckWindow(ctx, tx, s.InstallationID, j.raw, sub.outsideWindow, now)
			if err != nil {
				return err
			}
			if !w.Fits {
				return refused(refusal.NoWindow, "job %s on device %s: %s; cancel it and create it again", w.JobID, w.DeviceID, w)
			}
		}
		existing, err := s.subjectApprovals(ctx, tx, sub.value)
		if err != nil {
			return err
		}
		// Hardened mode: the requester and the approver are different users (8.1, E_SAME_APPROVER).
		if pol.ApprovalRules.RequireDistinctApprover {
			rows, err := tx.QueryContext(ctx, "SELECT role FROM approvals WHERE subject = ? AND user_id = ?", sub.value, a.UserID)
			if err != nil {
				return err
			}
			for rows.Next() {
				var role string
				rows.Scan(&role)
				if role != a.Role {
					rows.Close()
					return refused(refusal.SameApprover, "user %s already gave the %s of this %s", a.UserID, role, sub.kind)
				}
			}
			rows.Close()
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO approvals (approval_id, digest, subject_kind, subject, role, user_id, key_id, origin,
			sign_count, backup_eligible, created_at, expires_at, envelope) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			a.ApprovalID, o.DigestString(), sub.kind, sub.value, a.Role, a.UserID, res.KeyID, res.Origin, res.SignCount,
			res.Flags&0x08 != 0, a.CreatedAt, a.ExpiresAt, raw); err != nil {
			return err
		}
		if err := s.counter(ctx, tx, res.KeyID, res.SignCount, a.UserID, now); err != nil {
			return err
		}
		if err := audit.Append(ctx, tx, "user:"+userID, "approval.submit", sub.value, map[string]any{"approval_id": a.ApprovalID,
			"role": a.Role, "key_id": res.KeyID, "origin": res.Origin, "subject_kind": sub.kind, "outside_window": ow}); err != nil {
			return err
		}
		// Complete? The executor's own step 5 over every job of the subject with all its approvals.
		all := append(existing, raw)
		for _, j := range sub.jobs {
			jo, _, _ := envelope.Open(j.raw, s.InstallationID)
			var job payload.Job
			jo.Decode(&job)
			_, _, code, err := authz.VerifyApprovals(pol, s.InstallationID, jo.DigestString(), &job,
				authz.Auth{Approvals: all, BatchProof: j.proof}, nil, s.revoked(ctx), now)
			if code != refusal.OK {
				result.Incomplete = fmt.Sprintf("%s: %v", code, err)
				return nil
			}
		}
		result.Complete = true
		for _, j := range sub.jobs {
			r, err := tx.ExecContext(ctx, "UPDATE jobs SET state = 'ready' WHERE job_id = ? AND state = 'awaiting_approval'", j.id)
			if err != nil {
				return err
			}
			if n, _ := r.RowsAffected(); n == 1 {
				result.JobsReady++
				if err := audit.Append(ctx, tx, "user:"+userID, "job.state", j.id, map[string]any{"from": "awaiting_approval", "to": "ready"}); err != nil {
					return err
				}
				if err := db.Change(ctx, tx, j.device, "job"); err != nil {
					return err
				}
			}
		}
		if sub.batchID != "" {
			_, err := tx.ExecContext(ctx, "UPDATE batches SET state = 'ready' WHERE batch_id = ?", sub.batchID)
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (s *Service) subjectApprovals(ctx context.Context, q db.Querier, subject string) ([][]byte, error) {
	rows, err := q.QueryContext(ctx, "SELECT envelope FROM approvals WHERE subject = ? ORDER BY created_at, approval_id", subject)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][]byte
	for rows.Next() {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// counter is central clone detection (7.5): a counter above 0 that doesn't increase raises
// approver_key_clone_suspected (high). The approval itself is still accepted, as on devices (Common 6.2 step 5).
func (s *Service) counter(ctx context.Context, tx *sql.Tx, keyID string, count uint32, userID string, now int64) error {
	var max sql.NullInt64
	tx.QueryRowContext(ctx, "SELECT max_sign_count FROM credential_counters WHERE key_id = ? FOR UPDATE", keyID).Scan(&max)
	if max.Valid && count > 0 && int64(count) <= max.Int64 {
		if _, err := alerts.Raise(ctx, tx, "approver_key_clone_suspected", "high", "", keyID+"@"+fmt.Sprint(now),
			map[string]any{"key_id": keyID, "user_id": userID, "sign_count": count, "max_sign_count": max.Int64}); err != nil {
			return err
		}
	}
	// Insert or update without ON DUPLICATE KEY UPDATE, which needs UPDATE on key_id too (N154 grants).
	if !max.Valid {
		_, err := tx.ExecContext(ctx, "INSERT INTO credential_counters (key_id, max_sign_count, last_approval_at) VALUES (?, ?, ?)", keyID, count, now)
		return err
	}
	_, err := tx.ExecContext(ctx, "UPDATE credential_counters SET max_sign_count = GREATEST(max_sign_count, ?), last_approval_at = ? WHERE key_id = ?",
		count, now, keyID)
	return err
}
