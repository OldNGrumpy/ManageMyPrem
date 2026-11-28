// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package jobs

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"mmp/common/wua"
	"reflect"
	"time"

	"mmp/client/actions"
	"mmp/client/executor/store"
	"mmp/common/canon"
	"mmp/common/payload"
	"mmp/common/refusal"
	"mmp/common/schema"
	"mmp/common/semantic"
)

// Action, Declaration, ActionRequest and ActionOutcome live in mmp/client/actions (shared with the actions).
type (
	Action        = actions.Action
	Declaration   = actions.Declaration
	ActionRequest = actions.Request
	ActionOutcome = actions.Outcome
)

// checkBuiltin is step 11 for a built-in: the action exists on this client and the manifest equals or narrows its
// declaration. Narrowing is checked strictly in slice 3b: the same parameter names and types (a narrower pattern,
// enum or range is allowed only as an identical spec), the same network and output format, and a reboot mode no
// wider than the action's (backlog N186).
func (e *Engine) checkBuiltin(t *payload.Task) (refusal.Code, error) {
	a, ok := e.Actions[t.Action]
	if !ok {
		return refusal.TaskInvalid, fmt.Errorf("built-in %s not available on this client", t.Action)
	}
	d := a.Declaration()
	if t.Network != d.Network || t.Output.Format != d.Format {
		return refusal.TaskInvalid, fmt.Errorf("built-in %s: network %s / output %s, the action declares %s / %s", t.Action, t.Network, t.Output.Format, d.Network, d.Format)
	}
	rank := map[string]int{"never": 0, "may": 1, "always": 2}
	if rank[t.Reboot] > rank[d.Reboot] && !(d.Reboot == "may" && t.Reboot == "always") {
		return refusal.TaskInvalid, fmt.Errorf("built-in %s: reboot %s wider than %s", t.Action, t.Reboot, d.Reboot)
	}
	for name, spec := range t.Params {
		ds, ok := d.Params[name]
		if !ok || !reflect.DeepEqual(spec, ds) {
			return refusal.TaskInvalid, fmt.Errorf("built-in %s: parameter %s differs from the declaration", t.Action, name)
		}
	}
	return refusal.OK, nil
}

// rebootAction is system.reboot's side of startup recovery (LLD Client 5.5, 8.8): the wait for the restart, and the
// result in the new boot.
type rebootAction interface {
	Wait(ctx context.Context, before payload.Boot, requestedAt, deadline int64) ActionOutcome
	Finished(ctx context.Context, before payload.Boot, requestedAt int64) ActionOutcome
}

func rebootKey(jobID string) string { return "reboot_requested_at:" + jobID }

// runBuiltin runs a started built-in and records its RESULT. For system.reboot the request time goes to the journal
// first; boot_before is the boot stored at started (R143).
func (e *Engine) runBuiltin(ctx context.Context, jobID, runID string, task *payload.Task, params map[string]any) error {
	a := e.Actions[task.Action]
	if task.Action == "system.reboot" {
		if err := e.Store.Tx(ctx, func(tx *sql.Tx) error { return store.SetMeta(tx, rebootKey(jobID), fmt.Sprint(e.Now())) }); err != nil {
			return err
		}
	}
	out := a.Run(ctx, ActionRequest{Action: task.Action, JobID: jobID, Task: task, RunID: runID, Params: params, TimeoutS: task.TimeoutS})
	if ctx.Err() != nil {
		return nil // executor stopping (for system.reboot: the restart): recovery at the next start (5.5)
	}
	if out.Pending {
		return e.waitPending(ctx, jobID, task)
	}
	return e.finishBuiltin(ctx, jobID, task, out)
}

// waitPending waits for the final outcome of an action that handed off (client.update, LLD Client 8.9): checked
// every 5 s until there is one, or until the executor stops (the next executor's recovery waits again).
func (e *Engine) waitPending(ctx context.Context, jobID string, task *payload.Task) error {
	w, ok := e.Actions[task.Action].(actions.Waiter)
	if !ok {
		return fmt.Errorf("job %s: %s left pending without a waiter", jobID, task.Action)
	}
	for {
		if out, done := w.Outcome(jobID); done {
			return e.finishBuiltin(ctx, jobID, task, out)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(e.pendingPoll()):
		}
	}
}

func (e *Engine) pendingPoll() time.Duration {
	if e.PendingPoll > 0 {
		return e.PendingPoll
	}
	return 5 * time.Second
}

// recoverPending resumes the wait for a client.update left started (5.5): the update state decides; without one the
// job is interrupted like any other.
func (e *Engine) recoverPending(ctx context.Context, jobID string, task *payload.Task) bool {
	w, ok := e.Actions[task.Action].(actions.Waiter)
	if !ok {
		return false
	}
	if out, done := w.Outcome(jobID); done && out.Detail == "update state lost" {
		return false
	}
	e.mu.Lock()
	e.running[jobID] = true
	e.mu.Unlock()
	go func() {
		defer func() { e.mu.Lock(); delete(e.running, jobID); e.mu.Unlock() }()
		if err := e.waitPending(ctx, jobID, task); err != nil {
			e.Log.Printf("job %s: %v", jobID, err)
		}
	}()
	return true
}

func (e *Engine) finishBuiltin(ctx context.Context, jobID string, task *payload.Task, out ActionOutcome) error {
	if out.FinishedAt == 0 {
		out.FinishedAt = e.Now() // RESULT.finished_at: the rollout gate's deadline starts here (LLD Server 9.2)
	}
	err := e.Store.Tx(ctx, func(tx *sql.Tx) error {
		row, err := getRow(tx, jobID)
		if err != nil {
			return err
		}
		r := e.BuildBuiltin(tx, row, task, out)
		if _, err := tx.Exec("UPDATE jobs SET state = ?, finished_at = ? WHERE job_id = ?", r.State, e.Now(), jobID); err != nil {
			return err
		}
		if task.Action == "system.reboot" {
			if _, err := tx.Exec("DELETE FROM meta WHERE key = ?", rebootKey(jobID)); err != nil {
				return err
			}
		}
		// N232: the install outcome of a finished wua.install, for jobs that name it in after_job (Common 8 step 7a).
		if task.Action == "wua.install" && r.State == "finished" {
			if m, ok := r.Structured.(map[string]any); ok {
				if _, err := tx.Exec("INSERT OR REPLACE INTO job_outcomes (job_id, outcome) VALUES (?, ?)", jobID, wua.InstallOutcome(m)); err != nil {
					return err
				}
			}
		}
		return e.emitSized(tx, r, []byte(out.Stdout), []byte(out.Detail))
	})
	if err == nil && e.AfterBuiltin != nil {
		e.AfterBuiltin(task.Action)
	}
	return err
}

// recoverReboot handles a system.reboot left started (5.5, 8.8): a new boot ID → finished with boot_before and
// boot_after; the same boot with the restart requested and the timeout not reached (the executor restarted while the
// restart was pending) → wait again; anything else → false (interrupted).
func (e *Engine) recoverReboot(ctx context.Context, jobID string, task *payload.Task) bool {
	ra, ok := e.Actions["system.reboot"].(rebootAction)
	if !ok {
		return false
	}
	row, err := getRow(e.Store.DB, jobID)
	if err != nil || !row.BootID.Valid {
		return false
	}
	before := payload.Boot{ID: row.BootID.String, Time: row.BootTime.Int64}
	req, _ := store.MetaInt(e.Store.DB, rebootKey(jobID))
	if req == 0 {
		return false // the executor stopped before it asked the OS: interrupted
	}
	e.mu.Lock()
	e.running[jobID] = true
	e.mu.Unlock()
	go func() {
		defer func() { e.mu.Lock(); delete(e.running, jobID); e.mu.Unlock() }()
		var out ActionOutcome
		if e.Boot().ID != before.ID {
			out = ra.Finished(ctx, before, req)
		} else {
			out = ra.Wait(ctx, before, req, row.StartedAt.Int64+task.TimeoutS)
			if ctx.Err() != nil {
				return
			}
		}
		if err := e.finishBuiltin(ctx, jobID, task, out); err != nil {
			e.Log.Printf("job %s: system.reboot: %v", jobID, err)
		}
	}()
	return true
}

// BuildBuiltin builds the final RESULT of a built-in (LLD Client 8): depth and size of the result object
// (semantic.CheckStructured), then the action schema (schema.Structured), then the checks that need the whole RESULT
// (schema.BuiltinResult). A failed check drops the object: state failed, structured_error schema or too_large, so
// the executor never signs a RESULT the server would refuse (R213, R219, R222, R226). reboot_required of a finished
// built-in is the action's own member, false without one (R211, N98).
func (e *Engine) BuildBuiltin(q store.Q, row *journalRow, task *payload.Task, out ActionOutcome) *payload.Result {
	state := "finished"
	if out.Failed || out.Termination != "" {
		state = "failed"
	}
	if out.Interrupted { // N187: no exit code, termination, structured or reboot_required (Common 5.13)
		r := e.baseResult(q, row, "interrupted")
		if row.StartedAt.Valid {
			r.StartedAt = &row.StartedAt.Int64
		}
		if out.FinishedAt > 0 {
			r.FinishedAt = &out.FinishedAt
		}
		r.Stdout, r.Stderr, r.StdoutTruncated, r.StderrTruncated = capOutput([]byte(out.Stdout), []byte(out.Detail), OutputCap)
		return r
	}
	r := e.baseResult(q, row, state)
	if row.StartedAt.Valid {
		r.StartedAt = &row.StartedAt.Int64
	}
	if out.FinishedAt > 0 {
		r.FinishedAt = &out.FinishedAt
	}
	exit := out.Exit
	r.ExitCode = &exit
	r.Termination = out.Termination
	if out.Structured != nil && out.Termination == "" {
		v, err := canonical(out.Structured)
		switch {
		case err != nil:
			r.StructuredError = "schema"
		case errors.Is(semantic.CheckStructured(v), semantic.ErrStructuredDepth):
			r.StructuredError = "schema"
		case semantic.CheckStructured(v) != nil:
			r.StructuredError = "too_large"
		default:
			if code, path := schema.Structured(task.Action, v); code != refusal.OK {
				r.StructuredError = "schema"
				out.Detail += fmt.Sprintf("\nresult object refused by its schema: %s at %s", code, path)
			} else {
				r.Structured = v
				if r.State == "finished" {
					rr, _ := v.(map[string]any)["reboot_required"].(bool)
					r.RebootRequired = &rr
				}
				whole, _ := canonical(r)
				if code, path := schema.BuiltinResult(task.Action, whole); code != refusal.OK {
					r.Structured, r.RebootRequired, r.StructuredError = nil, nil, "schema"
					out.Detail += fmt.Sprintf("\nRESULT refused by the built-in rules: %s at %s", code, path)
				}
			}
		}
		if r.StructuredError != "" {
			r.State, r.Structured, r.RebootRequired = "failed", nil, nil
		}
	}
	if r.State == "finished" && r.RebootRequired == nil {
		f := false
		r.RebootRequired = &f
	}
	if r.State != "failed" {
		r.Termination, r.StructuredError = "", ""
	}
	r.Stdout, r.Stderr, r.StdoutTruncated, r.StderrTruncated = capOutput([]byte(out.Stdout), []byte(out.Detail), OutputCap)
	return r
}

func canonical(v any) (canon.Value, error) {
	b, err := canon.Marshal(v)
	if err != nil {
		return nil, err
	}
	return canon.Parse(b)
}
