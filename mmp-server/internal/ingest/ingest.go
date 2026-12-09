// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package ingest takes in executor-signed data (LLD Server 5.6): RESULTs and the heartbeat's STATUS in slice 1.
// INVENTORY, LOGBATCH and HEALTH are slice 6. Every envelope must be signed by the device's recorded executor key
// (T32); acknowledgements are per item and list exactly what is stored (D23).
package ingest

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"time"

	"mmp/common/canon"
	"mmp/common/envelope"
	"mmp/common/payload"
	"mmp/common/policy"
	"mmp/common/proto"
	"mmp/common/refusal"
	"mmp/common/schema"
	"mmp/common/semantic"
	"mmp/server/internal/alerts"
	"mmp/server/internal/audit"
	"mmp/server/internal/db"
	"mmp/server/internal/jobs"
	"mmp/server/internal/patchstate"
	"mmp/server/internal/software"
)

// Ingester holds what ingestion needs.
type Ingester struct {
	DB             *sql.DB
	InstallationID string
	Log            *log.Logger
	// Recovery reports recovery mode (LLD Server 11.4, D19): results go to results_quarantine; nil means never.
	Recovery func(context.Context) bool
}

// executorKey is the device's recorded executor key.
func executorKey(dev *db.Device) (map[string]envelope.Key, error) {
	k, ok := policy.KeyFor(dev.ExecutorKeyID, dev.ExecutorAlg, dev.ExecutorPub)
	if !ok {
		return nil, errors.New("ingest: stored executor key unusable")
	}
	return map[string]envelope.Key{k.ID: k}, nil
}

// verify runs Common 4.5 for an executor-signed envelope of typ: open, the device's executor key, then the schema
// and the semantic checks. It returns the parsed payload tree.
func (in *Ingester) verify(raw []byte, typ string, keys map[string]envelope.Key, out any) (*envelope.Opened, canon.Value, refusal.Code, error) {
	o, code, err := envelope.Open(raw, in.InstallationID)
	if code != refusal.OK {
		return nil, nil, code, err
	}
	if o.Env.Type != typ {
		return nil, nil, refusal.Envelope, fmt.Errorf("ingest: %s where %s expected", o.Env.Type, typ)
	}
	if len(o.ValidKeys(keys)) < 1 {
		return nil, nil, refusal.SigThreshold, errors.New("ingest: not signed by the device's executor key")
	}
	if code, path, err := o.DecodeChecked(out); code != refusal.OK {
		return nil, nil, code, fmt.Errorf("%v (%s)", err, path)
	}
	v, _ := canon.Parse(o.PayloadBytes)
	if code, path := semantic.Check(typ, v); code != refusal.OK {
		return nil, nil, code, fmt.Errorf("ingest: semantic check failed at %s", path)
	}
	return o, v, refusal.OK, nil
}

// Results handles POST /v1/results for the device of the client certificate.
func (in *Ingester) Results(ctx context.Context, deviceID string, items []json.RawMessage) (*proto.ResultsResponse, error) {
	dev, err := db.GetDevice(ctx, in.DB, deviceID)
	if err != nil {
		return nil, err
	}
	keys, err := executorKey(dev)
	if err != nil {
		return nil, err
	}
	resp := &proto.ResultsResponse{Acked: []proto.ResultAck{}, Rejected: []proto.Rejected{}}
	recovering := in.Recovery != nil && in.Recovery(ctx)
	for i, raw := range items {
		var ack *proto.ResultAck
		var err error
		if recovering {
			ack, err = in.quarantine(ctx, dev, keys, raw)
		} else {
			ack, err = in.result(ctx, dev, keys, raw)
		}
		if err != nil {
			resp.Rejected = append(resp.Rejected, proto.Rejected{Index: i, Error: err.Error()})
			in.auditReject(ctx, deviceID, "result.rejected", err)
			continue
		}
		resp.Acked = append(resp.Acked, *ack)
	}
	return resp, nil
}

func (in *Ingester) auditReject(ctx context.Context, deviceID, action string, cause error) {
	err := db.Tx(ctx, in.DB, func(tx *sql.Tx) error {
		return audit.Append(ctx, tx, "device:"+deviceID, action, deviceID, map[string]any{"error": cause.Error()})
	})
	if err != nil && in.Log != nil {
		in.Log.Printf("audit: %v", err)
	}
}

type rejectErr struct {
	code refusal.Code
	msg  string
}

func (e *rejectErr) Error() string { return string(e.code) + ": " + e.msg }

func reject(code refusal.Code, f string, a ...any) error {
	return &rejectErr{code, fmt.Sprintf(f, a...)}
}

// result verifies and stores one RESULT (5.6); nil error means stored (or already stored) and acked.
func (in *Ingester) result(ctx context.Context, dev *db.Device, keys map[string]envelope.Key, raw []byte) (*proto.ResultAck, error) {
	var r payload.Result
	_, tree, code, err := in.verify(raw, "RESULT", keys, &r)
	if code != refusal.OK {
		return nil, reject(code, "%v", err)
	}
	if r.DeviceID != dev.ID {
		return nil, reject(refusal.Device, "RESULT for device %s on %s's connection", r.DeviceID, dev.ID)
	}
	var jobDevice, jobTask, jobDigest string
	err = in.DB.QueryRowContext(ctx, "SELECT device_id, task_digest, digest FROM jobs WHERE job_id = ?", r.JobID).Scan(&jobDevice, &jobTask, &jobDigest)
	if errors.Is(err, sql.ErrNoRows) || err == nil && jobDevice != dev.ID {
		return nil, reject(refusal.Device, "job %s doesn't belong to this device", r.JobID)
	}
	if err != nil {
		return nil, err
	}
	if r.TaskDigest != jobTask {
		return nil, reject(refusal.TaskUnknown, "task_digest differs from the job's")
	}
	ack := &proto.ResultAck{JobID: r.JobID, RunID: r.RunID, State: r.State}

	// HLD R220: job_digest must be the stored job's digest; otherwise quarantine, audit, alert, ack.
	if r.JobDigest != jobDigest {
		err := db.Tx(ctx, in.DB, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `INSERT IGNORE INTO results_quarantine (job_id, run_id, state, device_id, reason, received_at, envelope)
				VALUES (?, ?, ?, ?, 'job_mismatch', NOW(6), ?)`, r.JobID, r.RunID, r.State, dev.ID, []byte(raw)); err != nil {
				return err
			}
			// slice 7: alert result_job_mismatch (LLD Server 10).
			return audit.Append(ctx, tx, "device:"+dev.ID, "result.job_mismatch", r.JobID, map[string]any{"job_digest": r.JobDigest, "stored": jobDigest})
		})
		if err != nil {
			return nil, err
		}
		return ack, nil
	}

	// Layout by the stored task (R210, N91) and the built-in schemas (5.14, R214, N99).
	var taskEnv []byte
	if err := in.DB.QueryRowContext(ctx, "SELECT envelope FROM catalog_items WHERE digest = ?", jobTask).Scan(&taskEnv); err != nil {
		return nil, err
	}
	var task payload.Task
	if err := db.PayloadOf(taskEnv, &task); err != nil {
		return nil, err
	}
	structured, hasStructured := tree.(map[string]any)["structured"]
	valid := sql.NullBool{}
	switch task.Kind {
	case "script":
		if task.Output.Format == "text" && hasStructured {
			return nil, reject(refusal.Schema, "structured in a RESULT of a text-format script")
		}
		if hasStructured {
			valid = sql.NullBool{Bool: true, Valid: true} // an object within 256 KiB: schema and semantic checks above
		}
	case "builtin":
		if hasStructured {
			ok := true
			if code, path := schema.Structured(task.Action, structured); code != refusal.OK {
				ok = false
				in.auditReject(ctx, dev.ID, "result.structured_invalid", fmt.Errorf("%s at /structured%s", code, path))
			} else if code, path := schema.BuiltinResult(task.Action, tree); code != refusal.OK {
				ok = false
				in.auditReject(ctx, dev.ID, "result.structured_invalid", fmt.Errorf("%s at %s", code, path))
			}
			// slice 7: alert result_schema_invalid (LLD Server 10).
			valid = sql.NullBool{Bool: ok, Valid: true}
		}
	}

	err = db.Tx(ctx, in.DB, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT IGNORE INTO job_results (job_id, run_id, state, device_id, refusal_code, exit_code,
			structured_valid, received_at, envelope) VALUES (?, ?, ?, ?, ?, ?, ?, NOW(6), ?)`,
			r.JobID, r.RunID, r.State, dev.ID, sql.NullString{String: r.RefusalCode, Valid: r.RefusalCode != ""},
			r.ExitCode, valid, []byte(raw))
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil // duplicate: already stored, ack again
		}
		if _, err := jobs.Advance(ctx, tx, r.JobID, r.State, r.RefusalCode, "device:"+dev.ID); err != nil {
			return err
		}
		// Patch status (docs/patch-status.md): scan lists, installs and their KBs, and the wish for a scan after an
		// install or the restart that completes it (the worker creates that scan), in this transaction.
		if task.Kind == "builtin" && (patchstate.Relevant(task.Action) || patchstate.Triggers(task.Action)) {
			ps := patchstate.ResultIn{DeviceID: dev.ID, JobID: r.JobID, RunID: r.RunID, Action: task.Action, State: r.State,
				RefusalCode: r.RefusalCode, ReceivedAt: time.Now(), Valid: valid.Valid && valid.Bool, Structured: structured}
			if r.FinishedAt != nil {
				ps.FinishedAt = *r.FinishedAt
			}
			if err := patchstate.Result(ctx, tx, ps); err != nil {
				return err
			}
			if err := patchstate.WantScan(ctx, tx, ps); err != nil {
				return err
			}
		}
		// Installed software (docs/patch-status.md): a finished job that changes software, for "likely by".
		if task.Kind == "builtin" && software.JobKind(task.Action) != "" {
			var fin int64
			if r.FinishedAt != nil {
				fin = *r.FinishedAt
			}
			if err := software.Result(ctx, tx, dev.ID, r.JobID, task.Action, r.State, fin, time.Now().Unix()); err != nil {
				return err
			}
		}
		if task.Kind == "builtin" && valid.Valid && valid.Bool {
			if ref, ok := UpdateServerAlertRef(task.Action, structured); ok { // LLD Server 5.6, 10 (R223, R225, N126-N128)
				_, err := alerts.Raise(ctx, tx, "update_server_unavailable", "warning", dev.ID, ref,
					map[string]any{"job_id": r.JobID, "device_id": dev.ID, "action": task.Action})
				return err
			}
			if why, ok := RebootFailure(task.Action, structured); ok { // N224: a failed system.reboot names its reason
				_, err := alerts.Raise(ctx, tx, "reboot_failed", "warning", dev.ID, "job:"+r.JobID,
					map[string]any{"job_id": r.JobID, "device_id": dev.ID, "reason": why})
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return ack, nil
}

// ErrStaleStatus is a STATUS whose seq isn't above the stored one (409).
var ErrStaleStatus = errors.New("ingest: STATUS seq not above the stored one")

// RejectError is an invalid upload (400).
type RejectError struct{ Err error }

func (e *RejectError) Error() string { return e.Err.Error() }

// Heartbeat handles POST /v1/heartbeat (5.6): protocol range, the STATUS signed by the executor key with an
// increasing seq, device state from it, drift (5.7) and the queued_jobs reconciliation (5.5, D27).
func (in *Ingester) Heartbeat(ctx context.Context, deviceID string, req *proto.HeartbeatRequest, receivedAt int64) error {
	if req.Protocol < proto.MinProtocol || req.Protocol > proto.MaxProtocol {
		return &RejectError{fmt.Errorf("protocol %d outside %d..%d", req.Protocol, proto.MinProtocol, proto.MaxProtocol)}
	}
	if len(req.Status) == 0 {
		// The executor is down (LLD Client 4.3): only last_seen_at moves; the GUI shows "executor down" (slice 7).
		_, err := in.DB.ExecContext(ctx, "UPDATE devices SET last_seen_at = NOW(6), protocol = ? WHERE device_id = ?", req.Protocol, deviceID)
		return err
	}
	dev, err := db.GetDevice(ctx, in.DB, deviceID)
	if err != nil {
		return err
	}
	keys, err := executorKey(dev)
	if err != nil {
		return err
	}
	var s payload.Status
	if _, _, code, err := in.verify(req.Status, "STATUS", keys, &s); code != refusal.OK {
		return &RejectError{fmt.Errorf("%s: %v", code, err)}
	}
	if s.DeviceID != deviceID {
		return &RejectError{errors.New("STATUS for another device")}
	}
	if s.Seq <= dev.SeqStatus {
		return ErrStaleStatus
	}
	// 5.7 / Common 9.1: drift = executor_time − (receive − rtt/2), skipped when the STATUS is stale against agent_time.
	drift := sql.NullInt64{}
	if d := s.ExecutorTime - req.AgentTime; d <= 60 && d >= -60 {
		drift = sql.NullInt64{Int64: s.ExecutorTime - (receivedAt - req.LastRTTMs/2000), Valid: true}
	}
	held, _ := json.Marshal(s.Held)
	warnings, _ := json.Marshal(s.Warnings)
	reasons := sql.NullString{}
	if len(s.IsolationReasons) > 0 {
		b, _ := json.Marshal(s.IsolationReasons)
		reasons = sql.NullString{String: string(b), Valid: true}
	}
	return db.Tx(ctx, in.DB, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE devices SET seq_status = ?, held = ?, isolation_reasons = ?, key_storage = ?,
			client_version = ?, protocol = ?, last_seen_at = NOW(6), drift_s = ?,
			boot_changed_at = IF(boot_id IS NULL OR boot_id <> ?, NOW(6), boot_changed_at), boot_id = ?
			WHERE device_id = ? AND seq_status < ?`, s.Seq, string(held), reasons, s.KeyStorage, s.ClientVersion, req.Protocol,
			drift, s.Boot.ID, s.Boot.ID, deviceID, s.Seq)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrStaleStatus
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO status_reports (received_at, device_id, seq, executor_time, boot_id, boot_time,
			drift_s, warnings, envelope) VALUES (NOW(6), ?, ?, ?, ?, ?, ?, ?, ?)`, deviceID, s.Seq, s.ExecutorTime, s.Boot.ID,
			s.Boot.Time, drift, string(warnings), []byte(req.Status)); err != nil {
			return err
		}
		// N145: JOBs the device refused at intake authentication.
		if err := intakeRejected(ctx, tx, deviceID, s.IntakeRejected); err != nil {
			return err
		}
		// Slice 7: a device left in "update failed" (LLD Client 8.9 step 6, HLD 3.9) raises client_update_failed once
		// per device. Other warnings and drift: later (5.7, 10).
		if slices.Contains(s.Warnings, "W_UPDATE_FAILED") {
			if _, err := alerts.Raise(ctx, tx, "client_update_failed", "error", deviceID, "device:"+deviceID,
				map[string]any{"device_id": deviceID, "client_version": s.ClientVersion}); err != nil {
				return err
			}
		}
		// Slice 8: a revocation fork (HLD R183) fails closed on the device; the admin must look (alert once per device).
		if slices.Contains(s.Warnings, "W_REVOCATION_FORK") {
			if _, err := alerts.Raise(ctx, tx, "revocation_fork", "error", deviceID, "device:"+deviceID,
				map[string]any{"device_id": deviceID, "held_revocation": s.Held.Revocation}); err != nil {
				return err
			}
		}
		// D27: a delivered job listed in queued_jobs.ids is queued, even if its RESULT is still in transit. Absence
		// proves nothing (truncated or not).
		for _, id := range s.QueuedJobs.IDs {
			var st string
			err := tx.QueryRowContext(ctx, "SELECT state FROM jobs WHERE job_id = ? AND device_id = ?", id, deviceID).Scan(&st)
			if err == nil && slices.Contains([]string{"delivered"}, st) {
				if _, err := jobs.Advance(ctx, tx, id, "queued", "", "device:"+deviceID); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// intakeRejected handles STATUS.intake_rejected (N145). Each (device, digest) is acted on once, the first time a
// STATUS carries it: a job of this device whose jobs.digest matches moves to refused with the code unless it is
// already final (jobs.Advance never moves it back, so a later RESULT doesn't either), the event is audited and the
// warning alert job_rejected_by_device is raised once per job. A digest that matches none of the device's jobs is
// only audited.
func intakeRejected(ctx context.Context, tx *sql.Tx, deviceID string, entries []payload.IntakeRejection) error {
	for _, e := range entries {
		var jobID string
		err := tx.QueryRowContext(ctx, "SELECT job_id FROM jobs WHERE digest = ? AND device_id = ?", e.Digest, deviceID).Scan(&jobID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		res, err := tx.ExecContext(ctx, `INSERT IGNORE INTO intake_rejections (device_id, digest, code, at, job_id, first_seen)
			VALUES (?, ?, ?, ?, ?, NOW(6))`, deviceID, e.Digest, e.Code, e.At, sql.NullString{String: jobID, Valid: jobID != ""})
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			continue // already handled from an earlier STATUS
		}
		actor := "device:" + deviceID
		data := map[string]any{"digest": e.Digest, "code": e.Code, "at": e.At}
		if jobID == "" {
			if err := audit.Append(ctx, tx, actor, "job.intake_rejected_unmatched", e.Digest, data); err != nil {
				return err
			}
			continue
		}
		moved, err := jobs.Advance(ctx, tx, jobID, "refused", e.Code, actor)
		if err != nil {
			return err
		}
		data["moved"] = moved
		if err := audit.Append(ctx, tx, actor, "job.intake_rejected", jobID, data); err != nil {
			return err
		}
		if _, err := alerts.Raise(ctx, tx, "job_rejected_by_device", "warning", deviceID, jobID, data); err != nil {
			return err
		}
	}
	return nil
}

// RebootFailure returns the reason of a valid failed system.reboot result (N224).
func RebootFailure(action string, structured any) (string, bool) {
	s, _ := structured.(map[string]any)
	r, ok := s["reason"].(string)
	return r, action == "system.reboot" && ok
}

// UpdateServerAlertRef says whether a valid wua.* result raises update_server_unavailable and under which object
// (LLD Server 10; R223, R225, R228, R230, R235, N126-N128, N131, N133, N138): the top-level reason or any update's
// reason is update_server_unavailable; the reference is the signed source_endpoint when source_used is wsus
// ("wsus:unknown" when it is null), otherwise source_used ("unknown" when null). Never the current inventory.
func UpdateServerAlertRef(action string, structured any) (string, bool) {
	s, ok := structured.(map[string]any)
	if !ok || (action != "wua.scan" && action != "wua.install") {
		return "", false
	}
	hit := s["reason"] == "update_server_unavailable"
	if ups, ok := s["updates"].([]any); ok && !hit {
		for _, u := range ups {
			if m, ok := u.(map[string]any); ok && m["reason"] == "update_server_unavailable" {
				hit = true
				break
			}
		}
	}
	if !hit {
		return "", false
	}
	src, _ := s["source_used"].(string)
	switch src {
	case "":
		return "unknown", true
	case "wsus":
		if ep, ok := s["source_endpoint"].(string); ok && ep != "" {
			return ep, true
		}
		return "wsus:unknown", true
	}
	return src, true
}
