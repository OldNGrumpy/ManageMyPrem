// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package jobs is the executor's job intake (submit_job, LLD Client 5.3), scheduler (5.4), execution journal (5.5)
// and RESULT building (6.3). Every journal transition that matters commits before the action, and every final state
// commits together with its signed RESULT in the outbox.
package jobs

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"runtime"
	"strings"
	"sync"
	"time"

	"mmp/client/executor/outbox"
	"mmp/client/executor/sign"
	"mmp/client/executor/store"
	"mmp/client/run"
	"mmp/common/authz"
	"mmp/common/canon"
	"mmp/common/ids"
	"mmp/common/ipc"
	"mmp/common/payload"
	"mmp/common/refusal"
	"mmp/common/risk"
	"mmp/common/semantic"
	"mmp/common/standing"
)

// Engine runs jobs.
type Engine struct {
	Store                 *store.Store
	Key                   *sign.Key
	Runner                run.Runner
	InstallationID        string
	OSVersion             string
	GOOS                  string // the client OS for the interpreter rule; empty: runtime.GOOS
	ClientSecurityVersion int64
	Now                   func() int64
	Boot                  func() payload.Boot
	Log                   *log.Logger
	Actions               map[string]Action // built-ins on this client (LLD Client 8)
	// AfterBuiltin, when set, is told the action of each built-in whose final RESULT is in the outbox (the
	// collectors take an INVENTORY after wua.install, N196).
	AfterBuiltin func(action string)
	// UpdateFailed reports the "update failed" state (LLD Client 8.9 step 6; Common 8.1 D10); nil: never.
	UpdateFailed func() bool
	// Staged reports whether a job's artifact was handed over and verified (Windows, LLD Client 4.4); nil: the
	// action fetches it itself (Linux, through mmp-egress).
	Staged func(jobID string) bool
	// PendingPoll is how often a pending action's outcome is checked (default 5 s; tests shorten it).
	PendingPoll time.Duration

	once      sync.Once
	wake      chan struct{}
	readOnly  chan struct{} // 2 slots for read-only tasks (5.4)
	exclusive chan struct{} // 1 slot for everything else
	mu        sync.Mutex
	running   map[string]bool
	waitMu    sync.Mutex
	waiting   map[string]bool // jobs logged as waiting for their window
}

func (e *Engine) init() {
	e.once.Do(func() {
		e.wake = make(chan struct{}, 1)
		e.readOnly = make(chan struct{}, 2)
		e.exclusive = make(chan struct{}, 1)
		e.running = map[string]bool{}
	})
}

// Wake makes the scheduler look at the queue now (job intake, object install).
func (e *Engine) Wake() {
	e.init()
	select {
	case e.wake <- struct{}{}:
	default:
	}
}

// State builds authorization's view of the executor state from q (Common 8).
func (e *Engine) State(q store.Q) (authz.State, error) {
	st := authz.State{InstallationID: e.InstallationID, OSVersion: e.OSVersion, ClientSecurityVersion: e.ClientSecurityVersion}
	if e.UpdateFailed != nil {
		st.UpdateFailed = e.UpdateFailed()
	}
	var err error
	if st.Policy, err = store.Policy(q); err != nil {
		return st, err
	}
	if st.Settings, err = store.Settings(q); err != nil {
		return st, err
	}
	if st.Baseline, err = store.Baseline(q); err != nil {
		return st, err
	}
	rec, err := store.Record(q)
	if err != nil {
		return st, err
	}
	if rec != nil {
		st.DeviceID, st.OSFamily, st.Classes = rec.DeviceID, rec.OSFamily, rec.Classes
	}
	if st.TimeHighWater, err = store.MetaInt(q, "time_high_water"); err != nil {
		return st, err
	}
	st.Task = func(d string) (authz.TaskEntry, bool) { return store.TaskEntry(q, d) }
	st.Journal = func(id string) (authz.JournalEntry, bool) { return store.Journal(q, id) }
	st.RiskHistory = func(id string) risk.Level { return store.RiskHistory(q, id) }
	st.CanRun = e.canRun
	st.Counters = func(k string) uint32 {
		var c int64
		q.QueryRow("SELECT counter FROM webauthn_counters WHERE key_id = ?", k).Scan(&c)
		return uint32(c)
	}
	// Slice 8: approver keys revoked by REVOCATION kind approver_key (Common 5.7) are refused E_APPROVAL_INVALID.
	st.ApproverRevoked = func(k string) bool {
		var n int
		q.QueryRow("SELECT COUNT(*) FROM revoked_items WHERE kind = 'approver_key' AND ref = ?", k).Scan(&n)
		return n > 0
	}
	// Slice 10: standing approvals (Common 8.1): revoked by REVOCATION kind standing_id, and counted per UTC day.
	st.StandingRevoked = func(id string) bool {
		var n int
		q.QueryRow("SELECT COUNT(*) FROM revoked_items WHERE kind = 'standing_id' AND ref = ?", id).Scan(&n)
		return n > 0
	}
	st.StandingUsage = func(id, day string) int64 {
		var n int64
		q.QueryRow("SELECT count FROM standing_usage WHERE standing_id = ? AND day = ?", id, day).Scan(&n)
		return n
	}
	return st, nil
}

// waitLog logs a job waiting for its window once per job and executor run.
func (e *Engine) waitLog(jobID string, err error) {
	e.waitMu.Lock()
	defer e.waitMu.Unlock()
	if e.waiting == nil {
		e.waiting = map[string]bool{}
	}
	if !e.waiting[jobID] {
		e.waiting[jobID] = true
		e.Log.Printf("job %s waits: %v", jobID, err)
	}
}

// RefuseRevoked refuses queued jobs whose task is now revoked (task_digest or task_id, Client 5.2), with a signed
// RESULT, inside the install transaction of the REVOCATION. Jobs the revocation affects otherwise (an approver key)
// are refused when they start, where the whole pipeline runs again.
func (e *Engine) RefuseRevoked(tx *sql.Tx) error {
	rows, err := tx.Query("SELECT job_id, task_digest FROM jobs WHERE state = 'queued'")
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id, d string
		if err := rows.Scan(&id, &d); err != nil {
			rows.Close()
			return err
		}
		if t, ok := store.TaskEntry(tx, d); ok && t.Revoked {
			ids = append(ids, id)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	now := e.Now()
	for _, id := range ids {
		if _, err := tx.Exec("UPDATE jobs SET state = 'refused', refusal = ?, finished_at = ? WHERE job_id = ?", string(refusal.TaskRevoked), now, id); err != nil {
			return err
		}
		row, err := getRow(tx, id)
		if err != nil {
			return err
		}
		r := e.baseResult(tx, row, "refused")
		r.RefusalCode = string(refusal.TaskRevoked)
		if err := e.emit(tx, r); err != nil {
			return err
		}
		e.Log.Printf("job %s refused: its task was revoked", id)
	}
	return nil
}

// recordApprovals keeps the highest sign count per approver key and raises W_COUNTER_REGRESSION (Common 6.2 step 5).
func recordApprovals(tx *sql.Tx, uses []authz.ApprovalUse) error {
	for _, u := range uses {
		if u.CounterRegression {
			if err := store.SetWarning(tx, "W_COUNTER_REGRESSION", true); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(`INSERT INTO webauthn_counters (key_id, counter) VALUES (?, ?)
			ON CONFLICT (key_id) DO UPDATE SET counter = MAX(counter, excluded.counter)`, u.KeyID, u.SignCount); err != nil {
			return err
		}
	}
	return nil
}

// canRun is step 11: unprivileged scripts without network, bash/sh on Linux and powershell on Windows (Common 5.4.3,
// slice 3a), when the runner's self-test passes. On Windows, tasks with network other than none are refused in v1
// anyway (LLD Client 6.2, no Windows mmp-egress).
func (e *Engine) canRun(t *payload.Task) (refusal.Code, error) {
	switch {
	case t.Kind == "builtin":
		return e.checkBuiltin(t)
	case t.RunAs != "unprivileged":
		// slice 3: the restricted root profile and privileged root scripts (6.1, Common 7.2).
		return refusal.Isolation, errors.New("only unprivileged scripts run in slice 1")
	case t.Network != "none":
		// slice 5: mmp-egress (LLD Client 7).
		return refusal.Isolation, errors.New("no egress proxy in slice 1")
	case !interpreterOK(e.GOOS, t.Interpreter):
		return refusal.OS, fmt.Errorf("interpreter %s not on %s", t.Interpreter, e.goos())
	}
	if ok, reasons := e.Runner.Available(); !ok {
		return refusal.Isolation, fmt.Errorf("isolation unavailable: %v", reasons)
	}
	return refusal.OK, nil
}

// journalRow is the part of a journal row a RESULT needs.
type journalRow struct {
	JobID, JobDigest, RunID, TaskDigest string
	BootID                              sql.NullString
	BootTime                            sql.NullInt64
	StartedAt                           sql.NullInt64
}

func getRow(q store.Q, jobID string) (*journalRow, error) {
	var r journalRow
	err := q.QueryRow("SELECT job_id, job_digest, run_id, task_digest, boot_id, boot_time, started_at FROM jobs WHERE job_id = ?", jobID).
		Scan(&r.JobID, &r.JobDigest, &r.RunID, &r.TaskDigest, &r.BootID, &r.BootTime, &r.StartedAt)
	return &r, err
}

func (e *Engine) deviceID(q store.Q) string { v, _ := store.Meta(q, "device_id"); return v }

// emit signs a RESULT and puts it in the outbox, in tx.
func (e *Engine) emit(tx *sql.Tx, r *payload.Result) error {
	env, err := e.Key.Sign("RESULT", r)
	if err != nil {
		return err
	}
	return outbox.Add(tx, "RESULT", []string{r.JobID, r.RunID, r.State}, env, e.Now())
}

func (e *Engine) baseResult(q store.Q, j *journalRow, state string) *payload.Result {
	r := &payload.Result{JobID: j.JobID, RunID: j.RunID, DeviceID: e.deviceID(q), TaskDigest: j.TaskDigest, JobDigest: j.JobDigest,
		Boot: e.Boot(), State: state}
	if j.BootID.Valid && (state == "finished" || state == "failed" || state == "interrupted") { // R153
		r.StartedBoot = &payload.Boot{ID: j.BootID.String, Time: j.BootTime.Int64}
	}
	return r
}

// Submit is submit_job (5.3).
func (e *Engine) Submit(ctx context.Context, req *ipc.SubmitJobReq) (*ipc.SubmitJobResp, error) {
	e.init()
	resp := &ipc.SubmitJobResp{}
	approvals := make([][]byte, len(req.Approvals))
	for i, a := range req.Approvals {
		approvals[i] = a
	}
	err := e.Store.Tx(ctx, func(tx *sql.Tx) error {
		st, err := e.State(tx)
		if err != nil {
			return err
		}
		// 1. Authenticate the envelope only. A job that doesn't authenticate isn't journaled: its payload isn't
		// trusted, so no RESULT can name it. It is reported by digest in STATUS.intake_rejected (N145).
		o, job, code, aerr := authz.Authenticate(req.Job, st)
		if code != refusal.OK {
			// N145: never a journal row, a RESULT or a job_id for it; the digest and code go into STATUS.
			resp.Refusal, resp.State = string(code), "refused"
			d := authz.IntakeDigest(req.Job)
			e.Log.Printf("submit_job refused before the journal: %s %s: %v", code, d, aerr)
			return store.AddIntakeRejected(tx, payload.IntakeRejection{Digest: d, Code: string(code), At: e.Now()})
		}
		// 2. Journal lookup first (D2, D28): a re-delivery returns the recorded state, never re-authorizes.
		if j, found := store.Journal(tx, job.JobID); found {
			if j.Digest != o.DigestString() {
				resp.Refusal, resp.State = string(refusal.Replay), "refused"
				return nil
			}
			resp.State, resp.Accepted = j.State, j.State != "refused"
			var rf sql.NullString
			tx.QueryRow("SELECT refusal FROM jobs WHERE job_id = ?", job.JobID).Scan(&rf)
			resp.Refusal = rf.String
			return nil
		}
		// 3. New job: the full pipeline, phase intake.
		now := e.Now()
		d, code, aerr := authz.AuthorizeJob(authz.Intake, req.Job, authz.Auth{Approvals: approvals, BatchProof: req.BatchProof, Standing: req.Standing}, st, now)
		state := "queued"
		if code != refusal.OK {
			state = "refused"
			e.Log.Printf("job %s refused at intake: %s: %v", job.JobID, code, aerr)
		} else if err := recordApprovals(tx, d.Approvals); err != nil {
			return err
		}
		ab, _ := json.Marshal(req.Approvals)
		row := &journalRow{JobID: job.JobID, JobDigest: o.DigestString(), RunID: ids.NewUUIDv7(), TaskDigest: job.TaskDigest}
		if _, err := tx.Exec(`INSERT INTO jobs (job_id, job_digest, run_id, task_digest, envelope, approvals, batch_proof, standing,
			not_before, not_after, state, refusal, received_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			row.JobID, row.JobDigest, row.RunID, row.TaskDigest, []byte(req.Job), ab, []byte(req.BatchProof), []byte(req.Standing),
			job.NotBefore, job.NotAfter, state, sql.NullString{String: string(code), Valid: code != refusal.OK}, now); err != nil {
			return err
		}
		// 4./5. The signed RESULT (queued or refused) goes into the outbox in the same transaction (D2).
		r := e.baseResult(tx, row, state)
		if code != refusal.OK {
			r.RefusalCode = string(code)
		}
		if err := e.emit(tx, r); err != nil {
			return err
		}
		resp.State, resp.Accepted = state, code == refusal.OK
		if code != refusal.OK {
			resp.Refusal = string(code)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	e.Wake()
	return resp, nil
}

// Queued returns up to max queued/started job IDs, oldest first, and their count (STATUS.queued_jobs, D27).
func Queued(q store.Q, max int) ([]string, int64, error) {
	var n int64
	if err := q.QueryRow("SELECT COUNT(*) FROM jobs WHERE state IN ('queued', 'started')").Scan(&n); err != nil {
		return nil, 0, err
	}
	rows, err := q.Query("SELECT job_id FROM jobs WHERE state IN ('queued', 'started') ORDER BY received_at, job_id LIMIT ?", max)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id string
		rows.Scan(&id)
		out = append(out, id)
	}
	return out, n, rows.Err()
}

// Run is the scheduler (5.4): it wakes on intake, every 30 s, and when a job's not_before arrives.
func (e *Engine) Run(ctx context.Context) {
	e.init()
	for {
		next := e.tick(ctx)
		wait := 30 * time.Second
		if next > 0 {
			if d := time.Duration(next-e.Now()) * time.Second; d < wait {
				wait = max(d, time.Second)
			}
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-e.wake:
		case <-t.C:
		}
		t.Stop()
	}
}

// tick starts every due queued job a slot is free for; it returns the earliest future not_before (0 = none).
func (e *Engine) tick(ctx context.Context) int64 {
	now := e.Now()
	rows, err := e.Store.DB.QueryContext(ctx, `SELECT j.job_id, j.not_before, COALESCE(c.effective_risk, ''), c.envelope FROM jobs j
		LEFT JOIN catalog_items c ON c.digest = j.task_digest WHERE j.state = 'queued' ORDER BY j.not_before, j.job_id`)
	if err != nil {
		e.Log.Printf("scheduler: %v", err)
		return 0
	}
	type due struct {
		id, risk string
		pkg      bool
	}
	var list []due
	needsArtifact := map[string]bool{}
	var next int64
	for rows.Next() {
		var id, r string
		var nb int64
		var tenv []byte
		rows.Scan(&id, &nb, &r, &tenv)
		var tk payload.Task
		isPkg := len(tenv) > 0 && store.PayloadOf(tenv, &tk) == nil && strings.HasPrefix(tk.Action, "pkg.")
		if e.Staged != nil && len(tenv) > 0 {
			// Windows (4.4): an artifact task starts only once its file is handed over and verified (checked below,
			// after the rows are closed: one database connection).
			var t payload.Task
			if store.PayloadOf(tenv, &t) == nil && t.Network == "artifact" {
				needsArtifact[id] = true
			}
		}
		if nb > now {
			if next == 0 || nb < next {
				next = nb
			}
			continue
		}
		list = append(list, due{id, r, isPkg})
	}
	rows.Close()
	for _, d := range list {
		if needsArtifact[d.id] && !e.Staged(d.id) {
			continue
		}
		e.mu.Lock()
		busy := e.running[d.id]
		e.mu.Unlock()
		if busy {
			continue
		}
		slot := e.exclusive
		if d.risk == string(risk.ReadOnly) && !d.pkg { // pkg.* always take the exclusive slot (Client 5.4)
			slot = e.readOnly
		}
		select {
		case slot <- struct{}{}:
		default:
			continue // no free slot; the next tick tries again
		}
		e.mu.Lock()
		e.running[d.id] = true
		e.mu.Unlock()
		go func(id string) {
			defer func() {
				<-slot
				e.mu.Lock()
				delete(e.running, id)
				e.mu.Unlock()
				e.Wake()
			}()
			if err := e.start(ctx, id); err != nil {
				e.Log.Printf("job %s: %v", id, err)
			}
		}(d.id)
	}
	return next
}

// start re-runs the whole pipeline (phase start) and commits queued → started in one write transaction (R126,
// R136), then runs the task and records its outcome.
func (e *Engine) start(ctx context.Context, jobID string) error {
	var spec run.Spec
	var task payload.Task
	var params map[string]any
	started := false
	err := e.Store.Tx(ctx, func(tx *sql.Tx) error {
		var env, appr, proof, stand []byte
		var state string
		if err := tx.QueryRow("SELECT envelope, approvals, batch_proof, standing, state FROM jobs WHERE job_id = ?", jobID).Scan(&env, &appr, &proof, &stand, &state); err != nil {
			return err
		}
		if state != "queued" {
			return nil // cancelled or already handled
		}
		st, err := e.State(tx)
		if err != nil {
			return err
		}
		var approvals [][]byte
		var raws []json.RawMessage
		json.Unmarshal(appr, &raws)
		for _, a := range raws {
			approvals = append(approvals, a)
		}
		now := e.Now()
		d, code, aerr := authz.AuthorizeJob(authz.Start, env, authz.Auth{Approvals: approvals, BatchProof: proof, Standing: stand}, st, now)
		row, err := getRow(tx, jobID)
		if err != nil {
			return err
		}
		if code == refusal.Window {
			// D25 (Client 5.4): outside the window the job waits; the scheduler asks again every 30 s, and once
			// now > not_after + tol step 7 makes it expired.
			e.waitLog(jobID, aerr)
			return nil
		}
		if code != refusal.OK {
			final := "refused"
			if code == refusal.Expired {
				final = "expired"
			}
			e.Log.Printf("job %s %s at start: %s: %v", jobID, final, code, aerr)
			if _, err := tx.Exec("UPDATE jobs SET state = ?, refusal = ?, finished_at = ? WHERE job_id = ?", final, string(code), now, jobID); err != nil {
				return err
			}
			r := e.baseResult(tx, row, final)
			r.RefusalCode = string(code)
			return e.emit(tx, r)
		}
		if err := recordApprovals(tx, d.Approvals); err != nil {
			return err
		}
		if d.Standing != nil { // D13: counted at start, in the transaction that marks the job started
			if _, err := tx.Exec(`INSERT INTO standing_usage (standing_id, day, count) VALUES (?, ?, 1)
				ON CONFLICT (standing_id, day) DO UPDATE SET count = count + 1`, d.Standing.SA.StandingID, standing.Day(now)); err != nil {
				return err
			}
		}
		boot := e.Boot()
		if _, err := tx.Exec("UPDATE jobs SET state = 'started', started_at = ?, boot_id = ?, boot_time = ?, unit_or_pid = ? WHERE job_id = ?",
			now, boot.ID, boot.Time, "mmp-task-"+row.RunID+".service", jobID); err != nil {
			return err
		}
		task = *d.Task
		spec = e.spec(row, d, task)
		params = d.Params
		started = true
		return nil
	})
	if err != nil || !started {
		return err
	}
	if task.Kind == "builtin" {
		return e.runBuiltin(ctx, jobID, spec.RunID, &task, params)
	}
	if _, err := e.Runner.Start(ctx, spec); err != nil {
		// A unit systemd refuses never ran (6.1: E_ISOLATION); the journal already says started, so it ends failed.
		e.Log.Printf("job %s: runner: %v", jobID, err)
		return e.finish(ctx, jobID, &task, run.Outcome{Isolation: err.Error(), FinishedAt: e.Now()})
	}
	out, err := e.Runner.Wait(ctx, spec.RunID, spec.TimeoutS)
	if err != nil {
		if ctx.Err() != nil {
			return nil // executor stopping: recovery at the next start reattaches or reports interrupted
		}
		return err
	}
	return e.finish(ctx, jobID, &task, out)
}

// spec builds the run: stdin document and environment of Common 5.4.3 (the runner adds the path variables).
func (e *Engine) spec(row *journalRow, d *authz.Decision, t payload.Task) run.Spec {
	in := map[string]any{"params": d.Params, "job": map[string]any{"job_id": row.JobID, "run_id": row.RunID,
		"device_id": d.Job.DeviceID, "task_id": t.TaskID, "task_version": t.Version, "task_digest": row.TaskDigest}}
	stdin, _ := canon.Marshal(in)
	env := map[string]string{"MMP_JOB_ID": row.JobID, "MMP_RUN_ID": row.RunID, "MMP_TASK_ID": t.TaskID}
	for name, v := range d.Params {
		switch x := v.(type) {
		case string:
			env["MMP_P_"+strings.ToUpper(name)] = x
		case int64:
			env["MMP_P_"+strings.ToUpper(name)] = fmt.Sprint(x)
		case bool:
			env["MMP_P_"+strings.ToUpper(name)] = fmt.Sprint(x)
		}
	}
	return run.Spec{RunID: row.RunID, Interpreter: t.Interpreter, Body: t.Body, Stdin: stdin, Env: env, TimeoutS: t.TimeoutS}
}

// finish turns an outcome into the final RESULT and commits it with the journal's final state (5.5).
func (e *Engine) finish(ctx context.Context, jobID string, task *payload.Task, out run.Outcome) error {
	return e.Store.Tx(ctx, func(tx *sql.Tx) error {
		row, err := getRow(tx, jobID)
		if err != nil {
			return err
		}
		r := e.BuildFinal(tx, row, task, out)
		if _, err := tx.Exec("UPDATE jobs SET state = ?, refusal = ?, finished_at = ? WHERE job_id = ?",
			r.State, sql.NullString{String: r.RefusalCode, Valid: r.RefusalCode != ""}, e.Now(), jobID); err != nil {
			return err
		}
		return e.emitSized(tx, r, out.Stdout, out.Stderr)
	})
}

// BuildFinal builds a final RESULT from a run's outcome (Common 5.4.3; LLD Client 6.3).
func (e *Engine) BuildFinal(q store.Q, row *journalRow, task *payload.Task, out run.Outcome) *payload.Result {
	state := "finished"
	if out.Isolation != "" || out.Termination != "" || out.ExitCode == nil || *out.ExitCode != 0 {
		state = "failed"
	}
	r := e.baseResult(q, row, state)
	r.ExitCode = out.ExitCode
	if row.StartedAt.Valid {
		r.StartedAt = &row.StartedAt.Int64
	}
	if out.FinishedAt > 0 {
		r.FinishedAt = &out.FinishedAt
	}
	if out.Isolation != "" { // sandbox-run refused (exit 97) or systemd refused the unit: the task never ran
		r.RefusalCode = string(refusal.Isolation)
		r.ExitCode = nil
	}
	r.Termination = out.Termination
	if len(out.OutputErrors) > 0 {
		oe := out.OutputErrors[0]
		r.OutputError = &oe
	}
	resultRefused := false
	for _, oe := range out.OutputErrors {
		resultRefused = resultRefused || oe.Stream == "result"
	}
	// Structured result (R208, R210, R219, R222; N89, N91, N108, N112).
	if task.Output.Format == "json" && !resultRefused && out.Isolation == "" && len(out.Result) > 0 {
		switch v, err := canon.Parse(out.Result); {
		case len(out.Result) > run.MaxResult:
			r.StructuredError = "too_large"
		case err != nil:
			r.StructuredError = "invalid_json"
		default:
			if _, isObj := v.(map[string]any); !isObj {
				r.StructuredError = "not_object"
			} else if err := semantic.CheckStructured(v); errors.Is(err, semantic.ErrStructuredDepth) {
				r.StructuredError = "invalid_json"
			} else if err != nil {
				r.StructuredError = "too_large"
			} else {
				r.Structured = v
			}
		}
		if r.StructuredError != "" {
			r.State, r.Structured = "failed", nil
		}
	}
	if r.State != "failed" {
		r.Termination, r.StructuredError = "", ""
	}
	if r.State == "finished" { // R211 amended, N98
		rr := out.ExitCode != nil && (*out.ExitCode == 3010 || *out.ExitCode == 1641)
		if m, ok := r.Structured.(map[string]any); ok && m["reboot_required"] == true {
			rr = true
		}
		r.RebootRequired = &rr
	}
	r.Stdout, r.Stderr, r.StdoutTruncated, r.StderrTruncated = capOutput(out.Stdout, out.Stderr, OutputCap)
	if out.Isolation != "" && r.Stderr == "" {
		r.Stderr = out.Isolation
	}
	return r
}

// emitSized signs the RESULT and checks the serialized envelope against 2.5 MiB (Common 13, D33): while it is
// larger, the stream budget is halved, the output rebuilt and output_reduced set.
func (e *Engine) emitSized(tx *sql.Tx, r *payload.Result, stdout, stderr []byte) error {
	total := OutputCap
	for {
		env, err := e.Key.Sign("RESULT", r)
		if err != nil {
			return err
		}
		if len(env) <= ResultEnvCap || total < 1024 {
			return outbox.Add(tx, "RESULT", []string{r.JobID, r.RunID, r.State}, env, e.Now())
		}
		total /= 2
		r.Stdout, r.Stderr, r.StdoutTruncated, r.StderrTruncated = capOutput(stdout, stderr, total)
		r.OutputReduced = true
	}
}

func (e *Engine) goos() string {
	if e.GOOS != "" {
		return e.GOOS
	}
	return runtime.GOOS
}

// interpreterOK is Common 5.4.3's fixed interpreter list per OS.
func interpreterOK(goos, interp string) bool {
	if goos == "" {
		goos = runtime.GOOS
	}
	if goos == "windows" {
		return interp == "powershell"
	}
	return interp == "bash" || interp == "sh"
}
