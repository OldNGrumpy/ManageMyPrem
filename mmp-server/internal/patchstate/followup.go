// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package patchstate

// Scan after install (docs/patch-status.md, migration 0024): after an update install has run on a device, the
// server scans the device by itself, so the Updates pages show the state after the install instead of the list from
// before it. The intake (serve process, which may have no job key) only records the wish in its transaction
// (WantScan); the worker, which holds the job key, turns the wishes into read-only scan jobs (FollowUps.Tick).

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"mmp/common/baseline"
	"mmp/common/payload"
	"mmp/common/risk"
	"mmp/server/internal/db"
	"mmp/server/internal/jobs"
)

// Origin is the jobs.origin of a scan the server creates after an install; its origin_ref and created_by are
// "followup:<trigger job ID>".
const Origin = "followup"

// FollowUpValidity is a follow-up scan's not_after − not_before: long enough for a device that restarts after the
// install or is offline for a while, short enough that a wish doesn't run days later. It is capped by the device's
// baseline (max_validity_s.default); without a baseline class the job gets one hour.
const FollowUpValidity = 6 * 3600

// States of a scan_followups row.
const (
	FollowOpen    = "open"    // the worker hasn't decided yet
	FollowCreated = "created" // scan_job is the scan the worker created
	FollowCovered = "covered" // a scan after the trigger is already stored or ran (scan_job: its job, when known)
	FollowSkipped = "skipped" // no scan: note says why
)

// Triggers says whether a RESULT of the built-in action may want a scan after it (WantScan).
func Triggers(action string) bool {
	switch action {
	case "wua.install", "pkg.upgrade", "system.reboot":
		return true
	}
	return false
}

// ScanAction is the built-in scan action of a scan kind.
func ScanAction(kind string) string {
	switch kind {
	case KindWUA:
		return "wua.scan"
	case KindPkg:
		return "pkg.list_updates"
	}
	return ""
}

// WantScan records that a scan of the device is wanted after this RESULT, in the intake transaction that stored it
// (only call it for a RESULT that was newly stored; Backfill never calls it). A wua.install or pkg.upgrade that ran
// (finished, failed or interrupted: it may have changed the device; refused, expired and cancelled runs changed
// nothing) wants a scan of its kind; a finished system.reboot wants one when the stored scan is marked stale
// (changed_since: the restart completes what an install staged), of the stored scan's kind. Nothing is recorded
// while the option scan_after_install is off. One row per trigger job: a second RESULT of the same job (a duplicate,
// another run, or the same RESULT promoted again after a restore) adds nothing.
func WantScan(ctx context.Context, tx *sql.Tx, r ResultIn) error {
	var kind string
	switch r.Action {
	case "wua.install", "pkg.upgrade":
		switch r.State {
		case "finished", "failed", "interrupted":
		default:
			return nil
		}
		kind = kindOf(r.Action)
	case "system.reboot":
		if r.State != "finished" {
			return nil
		}
		var k sql.NullString
		var changed sql.NullInt64
		err := tx.QueryRowContext(ctx, "SELECT kind, changed_since FROM device_scan WHERE device_id = ?", r.DeviceID).Scan(&k, &changed)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if !changed.Valid || ScanAction(k.String) == "" {
			return nil
		}
		kind = k.String
	default:
		return nil
	}
	on, err := ScanAfterInstall(ctx, tx)
	if err != nil || !on {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT IGNORE INTO scan_followups (trigger_job, device_id, action, kind, trigger_at, created_at)
		VALUES (?, ?, ?, ?, ?, NOW(6))`, r.JobID, r.DeviceID, r.Action, kind, r.at())
	return err
}

// FollowUps is the worker's part: it creates the wanted scans with the job key.
type FollowUps struct {
	DB      *sql.DB
	Creator *jobs.Creator
	Now     func() time.Time
	Log     *log.Logger
}

type wish struct {
	trigger, device, action, kind string
	at                            int64
}

// Tick handles the open wishes, one device at a time, and returns the number of scan jobs created. With nothing
// open it costs one indexed query. Per device, in one transaction that holds the device's device_scan row (as the
// intake does):
//   - wishes whose trigger is not newer than the stored scan are covered by it;
//   - a follow-up job that already exists for a wish (uq_origin) closes it;
//   - while a scan of the device is open (not ended, allowed to start), the wishes wait;
//   - a scan the device ran after the trigger whose job a restored database lacks (its RESULT kept in quarantine
//     with reason recovery) covers them;
//   - else one scan job is created for all of them (origin followup, origin_ref and created_by followup:<the newest
//     trigger>), read-only and without approval (jobs.Request.Unattended), or, when no task fits, the job would need
//     an approval or isn't read-only, or the creation is refused, the wishes are closed with the reason.
//
// A database error leaves the device's wishes open for the next tick. While the option is off, open wishes are
// closed unused.
func (f *FollowUps) Tick(ctx context.Context) (int, error) {
	rows, err := f.DB.QueryContext(ctx, `SELECT trigger_job, device_id, action, kind, trigger_at FROM scan_followups WHERE state = 'open'
		ORDER BY device_id, trigger_at, trigger_job LIMIT 1000`)
	if err != nil {
		return 0, err
	}
	var ws []wish
	for rows.Next() {
		var w wish
		if err := rows.Scan(&w.trigger, &w.device, &w.action, &w.kind, &w.at); err != nil {
			rows.Close()
			return 0, err
		}
		ws = append(ws, w)
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(ws) == 0 {
		return 0, err
	}
	on, err := ScanAfterInstall(ctx, f.DB)
	if err != nil {
		return 0, err
	}
	created := 0
	var first error
	for i := 0; i < len(ws); {
		j := i
		for j < len(ws) && ws[j].device == ws[i].device {
			j++
		}
		var ok bool
		var err error
		if on {
			ok, err = f.device(ctx, ws[i].device, ws[i].kind)
		} else {
			err = db.Tx(ctx, f.DB, func(tx *sql.Tx) error {
				return closeWishes(ctx, tx, ws[i:j], FollowSkipped, "", "scan after install was turned off")
			})
		}
		if err != nil {
			if first == nil {
				first = fmt.Errorf("device %s: %w", ws[i].device, err)
			}
		} else if ok {
			created++
		}
		i = j
	}
	return created, first
}

// device handles the open wishes of one device; true when it created a scan job.
func (f *FollowUps) device(ctx context.Context, deviceID, kind string) (bool, error) {
	created := false
	err := db.Tx(ctx, f.DB, func(tx *sql.Tx) error {
		created = false
		// The device's device_scan row serializes this with the device's intakes (and with a second worker).
		if _, _, err := ensureScanRow(ctx, tx, deviceID, kind); err != nil {
			return err
		}
		ws, err := openWishes(ctx, tx, deviceID)
		if err != nil || len(ws) == 0 {
			return err
		}
		var scanned sql.NullInt64
		var scanJob sql.NullString
		if err := tx.QueryRowContext(ctx, "SELECT scanned_at, job_id FROM device_scan WHERE device_id = ?", deviceID).Scan(&scanned, &scanJob); err != nil {
			return err
		}
		// Covered by the stored scan: it finished at or after the trigger (the rule of changed_since).
		var rest, covered []wish
		for _, w := range ws {
			if scanned.Valid && scanned.Int64 >= w.at {
				covered = append(covered, w)
			} else {
				rest = append(rest, w)
			}
		}
		if err := closeWishes(ctx, tx, covered, FollowCovered, scanJob.String, "a scan after it was already stored"); err != nil {
			return err
		}
		if len(rest) == 0 {
			return nil
		}
		// A follow-up job that exists already (uq_origin) is that wish's scan, never a second one.
		if done, err := existingFollowUps(ctx, tx, deviceID, rest); err != nil {
			return err
		} else if len(done) > 0 {
			for trig, job := range done {
				if err := closeWishes(ctx, tx, []wish{{trigger: trig}}, FollowCreated, job, ""); err != nil {
					return err
				}
			}
			return nil // the rest next tick, after that job
		}
		now := f.Now().Unix()
		if open, err := openScan(ctx, tx, deviceID, now); err != nil || open {
			return err // wait for it: its result covers the wishes or it ends without one
		}
		if at, ok, err := scannedBeforeRestore(ctx, tx, deviceID); err != nil {
			return err
		} else if ok {
			var still []wish
			for _, w := range rest {
				if at >= w.at {
					if err := closeWishes(ctx, tx, []wish{w}, FollowCovered, "",
						"the device scanned after it; that scan's job isn't in the restored database"); err != nil {
						return err
					}
				} else {
					still = append(still, w)
				}
			}
			if rest = still; len(rest) == 0 {
				return nil
			}
		}
		newest := rest[len(rest)-1]
		action := ScanAction(newest.kind)
		digest, why, err := chooseTask(ctx, tx, deviceID, action)
		if err != nil {
			return err
		}
		if digest == "" {
			return closeWishes(ctx, tx, rest, FollowSkipped, "", why)
		}
		validity, err := validityFor(ctx, tx, deviceID)
		if err != nil {
			return err
		}
		ref := Origin + ":" + newest.trigger
		id, _, _, err := f.Creator.CreateTx(ctx, tx, jobs.Request{DeviceID: deviceID, TaskDigest: digest, ValidityS: validity,
			CreatedBy: ref, Origin: Origin, OriginRef: ref, Unattended: true})
		var ue *jobs.UnattendedError
		var re *jobs.RefusedError
		switch {
		case err == nil:
			created = true
			if f.Log != nil {
				f.Log.Printf("scan after install: job %s (%s) on %s after job %s", id, action, deviceID, newest.trigger)
			}
			return closeWishes(ctx, tx, rest, FollowCreated, id, "")
		case errors.As(err, &ue) && ue.Mode == "approval":
			return closeWishes(ctx, tx, rest, FollowSkipped, "", "the scan task would need an approval on this device")
		case errors.As(err, &ue):
			return closeWishes(ctx, tx, rest, FollowSkipped, "", fmt.Sprintf("the scan task isn't read-only on this device (effective risk %s)", ue.Risk))
		case errors.As(err, &re):
			return closeWishes(ctx, tx, rest, FollowSkipped, "", "creating the scan was refused: "+err.Error())
		}
		return err
	})
	return created, err
}

func openWishes(ctx context.Context, tx *sql.Tx, deviceID string) ([]wish, error) {
	rows, err := tx.QueryContext(ctx, `SELECT trigger_job, device_id, action, kind, trigger_at FROM scan_followups
		WHERE state = 'open' AND device_id = ? ORDER BY trigger_at, trigger_job FOR UPDATE`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ws []wish
	for rows.Next() {
		var w wish
		if err := rows.Scan(&w.trigger, &w.device, &w.action, &w.kind, &w.at); err != nil {
			return nil, err
		}
		ws = append(ws, w)
	}
	return ws, rows.Err()
}

func closeWishes(ctx context.Context, tx *sql.Tx, ws []wish, state, scanJob, note string) error {
	for _, w := range ws {
		if _, err := tx.ExecContext(ctx, `UPDATE scan_followups SET state = ?, scan_job = ?, note = ?, closed_at = NOW(6)
			WHERE trigger_job = ? AND state = 'open'`, state, sql.NullString{String: scanJob, Valid: scanJob != ""},
			sql.NullString{String: clip(note, 255), Valid: note != ""}, w.trigger); err != nil {
			return err
		}
	}
	return nil
}

// existingFollowUps maps the wishes that already have a follow-up job to it.
func existingFollowUps(ctx context.Context, tx *sql.Tx, deviceID string, ws []wish) (map[string]string, error) {
	args := []any{Origin, deviceID}
	for _, w := range ws {
		args = append(args, Origin+":"+w.trigger)
	}
	rows, err := tx.QueryContext(ctx, "SELECT job_id, origin_ref FROM jobs WHERE origin = ? AND device_id = ? AND origin_ref IN ("+marks(len(ws))+")", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, ref string
		if err := rows.Scan(&id, &ref); err != nil {
			return nil, err
		}
		out[strings.TrimPrefix(ref, Origin+":")] = id
	}
	return out, rows.Err()
}

// taskAction is the built-in action of a stored task ("" for a script or an unknown digest).
func taskAction(ctx context.Context, q db.Querier, digest string) (string, error) {
	var env []byte
	err := q.QueryRowContext(ctx, "SELECT envelope FROM catalog_items WHERE digest = ? AND kind = 'TASK'", digest).Scan(&env)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var t payload.Task
	if err := db.PayloadOf(env, &t); err != nil || t.Kind != "builtin" {
		return "", nil
	}
	return t.Action, nil
}

func isScan(action string) bool { return action == "wua.scan" || action == "pkg.list_updates" }

// openScan says whether a scan job of the device hasn't ended and may start already (one planned for later, e.g.
// by a schedule, doesn't hold the follow-up back).
func openScan(ctx context.Context, tx *sql.Tx, deviceID string, now int64) (bool, error) {
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT task_digest FROM jobs WHERE device_id = ? AND not_before <= ?
		AND state IN ('draft', 'awaiting_approval', 'ready', 'delivered', 'queued', 'cancel_pending')`, deviceID, now)
	if err != nil {
		return false, err
	}
	var digests []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			rows.Close()
			return false, err
		}
		digests = append(digests, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return false, err
	}
	for _, d := range digests {
		a, err := taskAction(ctx, tx, d)
		if err != nil {
			return false, err
		}
		if isScan(a) {
			return true, nil
		}
	}
	return false, nil
}

// scannedBeforeRestore is the newest finished_at of a finished scan RESULT of the device that is kept in
// quarantine after a restore (reason recovery: the restored database lacks its job, so it was never stored). Such
// a RESULT was verified against the device's executor key when it was quarantined.
func scannedBeforeRestore(ctx context.Context, tx *sql.Tx, deviceID string) (int64, bool, error) {
	rows, err := tx.QueryContext(ctx, "SELECT envelope FROM results_quarantine WHERE device_id = ? AND reason = 'recovery' AND state = 'finished'", deviceID)
	if err != nil {
		return 0, false, err
	}
	var rs []payload.Result
	for rows.Next() {
		var env []byte
		if err := rows.Scan(&env); err != nil {
			rows.Close()
			return 0, false, err
		}
		var r payload.Result
		if db.PayloadOf(env, &r) == nil && r.FinishedAt != nil {
			rs = append(rs, r)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, false, err
	}
	var at int64
	found := false
	for _, r := range rs {
		a, err := taskAction(ctx, tx, r.TaskDigest)
		if err != nil {
			return 0, false, err
		}
		if isScan(a) && (!found || *r.FinishedAt > at) {
			at, found = *r.FinishedAt, true
		}
	}
	return at, found, nil
}

// chooseTask picks the scan task among the active, unrevoked catalog tasks with the built-in action that run on the
// device's OS family: the active version of the task that ran the device's newest stored scan, else the only one
// that fits. "" with the reason when none can be chosen.
func chooseTask(ctx context.Context, q db.Querier, deviceID, action string) (string, string, error) {
	dev, err := db.GetDevice(ctx, q, deviceID)
	if errors.Is(err, db.ErrNotFound) {
		return "", "the device is unknown", nil
	}
	if err != nil {
		return "", "", err
	}
	if dev.State != "active" {
		return "", "the device is " + dev.State, nil
	}
	gen, _, err := db.Latest(ctx, q, "CATALOG")
	if err != nil {
		return "", "", err
	}
	rows, err := q.QueryContext(ctx, `SELECT c.digest, c.item_id, c.envelope FROM catalog_items c
		JOIN catalog_active a ON a.digest = c.digest AND a.generation = ? WHERE c.kind = 'TASK'
		AND NOT EXISTS (SELECT 1 FROM revoked r WHERE (r.kind = 'task_digest' AND r.ref = c.digest) OR (r.kind = 'task_id' AND r.ref = c.item_id))
		ORDER BY c.item_id, c.digest`, gen)
	if err != nil {
		return "", "", err
	}
	type cand struct{ digest, item string }
	var cs []cand
	for rows.Next() {
		var c cand
		var env []byte
		if err := rows.Scan(&c.digest, &c.item, &env); err != nil {
			rows.Close()
			return "", "", err
		}
		var t payload.Task
		if db.PayloadOf(env, &t) != nil || t.Kind != "builtin" || t.Action != action {
			continue
		}
		for _, o := range t.OS {
			if o.Family == dev.OSFamily {
				cs = append(cs, c)
				break
			}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return "", "", err
	}
	// The task of the newest stored scan, by its task ID: the version the catalog has active now.
	var last sql.NullString
	err = q.QueryRowContext(ctx, `SELECT c.item_id FROM device_scan s JOIN jobs j ON j.job_id = s.job_id JOIN catalog_items c ON c.digest = j.task_digest
		WHERE s.device_id = ?`, deviceID).Scan(&last)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", "", err
	}
	for _, c := range cs {
		if last.Valid && c.item == last.String {
			return c.digest, "", nil
		}
	}
	switch len(cs) {
	case 1:
		return cs[0].digest, "", nil
	case 0:
		return "", fmt.Sprintf("no active task with the built-in action %s runs on this device's OS", action), nil
	}
	return "", fmt.Sprintf("%d active tasks with the built-in action %s fit this device and none of them ran its last scan", len(cs), action), nil
}

// validityFor is FollowUpValidity within the device's baseline limit for read-only jobs.
func validityFor(ctx context.Context, q db.Querier, deviceID string) (int64, error) {
	dev, err := db.GetDevice(ctx, q, deviceID)
	if err != nil {
		return 0, err
	}
	bl, err := db.CurrentBaseline(ctx, q)
	if err != nil {
		return 0, err
	}
	lim := baseline.Effective(bl, dev.Classes)
	if !lim.Any {
		return 3600, nil
	}
	v := int64(FollowUpValidity)
	if m := lim.MaxValidity(string(risk.ReadOnly)); m > 0 {
		v = min(v, m)
	}
	return v, nil
}

// FollowUp is what became of the scan wanted after a trigger job (the job page's line).
type FollowUp struct {
	State, ScanJob, Note string
	Action               string // the trigger's action
}

// FollowUpOf returns the scan_followups row of a trigger job, nil when it wanted no scan.
func FollowUpOf(ctx context.Context, q db.Querier, triggerJob string) (*FollowUp, error) {
	var f FollowUp
	var job, note sql.NullString
	err := q.QueryRowContext(ctx, "SELECT state, scan_job, note, action FROM scan_followups WHERE trigger_job = ?", triggerJob).
		Scan(&f.State, &job, &note, &f.Action)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	f.ScanJob, f.Note = job.String, note.String
	return &f, nil
}
