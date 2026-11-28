// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package jobs

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"mmp/client/executor/store"
	"mmp/common/envelope"
	"mmp/common/ipc"
	"mmp/common/payload"
	"mmp/common/policy"
	"mmp/common/refusal"
)

// CancelRefused is a CANCEL the executor doesn't accept as a whole (nothing is cancelled).
type CancelRefused struct {
	Code refusal.Code
	Err  error
}

func (e *CancelRefused) Error() string { return fmt.Sprintf("%s: %v", e.Code, e.Err) }

func cancelRefused(code refusal.Code, f string, a ...any) error {
	return &CancelRefused{code, fmt.Errorf(f, a...)}
}

// Cancel is cancel_job (Common 5.12, 11; LLD Client 5.4, 5.5): a CANCEL signed by a server job key valid at its
// issued_at, for this device, issued_at not ahead of the clock by more than the tolerance. Each listed job that is
// still queued becomes cancelled with a signed RESULT cancelled, in one SQLite write transaction: start() takes the
// same lock and re-reads the state, so a cancel committed first makes the start do nothing and a start committed
// first leaves the job started (R136). A started or final job is answered in not_cancelled with its state and gets
// no RESULT for the cancel (R148); a job the executor never received is answered with state unknown.
func (e *Engine) Cancel(ctx context.Context, raw []byte) (*ipc.CancelJobResp, error) {
	e.init()
	resp := &ipc.CancelJobResp{Cancelled: []string{}, NotCancelled: []ipc.NotCancelled{}}
	err := e.Store.Tx(ctx, func(tx *sql.Tx) error {
		o, code, err := envelope.Open(raw, e.InstallationID)
		if code != refusal.OK {
			return cancelRefused(code, "%v", err)
		}
		if o.Env.Type != "CANCEL" {
			return cancelRefused(refusal.Envelope, "cancel_job got a %s", o.Env.Type)
		}
		var c payload.Cancel
		if code, path, err := o.DecodeChecked(&c); code != refusal.OK {
			return cancelRefused(code, "%v (%s)", err, path)
		}
		pol, err := store.Policy(tx)
		if err != nil {
			return err
		}
		if pol == nil {
			return cancelRefused(refusal.SigThreshold, "no POLICY installed yet")
		}
		if len(o.ValidKeys(policy.JobKeysAt(pol, c.IssuedAt))) < 1 {
			return cancelRefused(refusal.SigThreshold, "CANCEL not signed by a server job key valid at issued_at")
		}
		if dev := e.deviceID(tx); dev == "" || dev != c.DeviceID {
			return cancelRefused(refusal.Device, "CANCEL for device %s", c.DeviceID)
		}
		now := e.Now()
		if c.IssuedAt > now+pol.Time.ToleranceS {
			return cancelRefused(refusal.Clock, "issued_at %d ahead of the local clock", c.IssuedAt)
		}
		for _, id := range c.JobIDs {
			var state string
			err := tx.QueryRow("SELECT state FROM jobs WHERE job_id = ?", id).Scan(&state)
			switch {
			case errors.Is(err, sql.ErrNoRows):
				resp.NotCancelled = append(resp.NotCancelled, ipc.NotCancelled{JobID: id, State: "unknown"})
				continue
			case err != nil:
				return err
			case state != "queued":
				resp.NotCancelled = append(resp.NotCancelled, ipc.NotCancelled{JobID: id, State: state})
				continue
			}
			if _, err := tx.Exec("UPDATE jobs SET state = 'cancelled', finished_at = ? WHERE job_id = ? AND state = 'queued'", now, id); err != nil {
				return err
			}
			row, err := getRow(tx, id)
			if err != nil {
				return err
			}
			if err := e.emit(tx, e.baseResult(tx, row, "cancelled")); err != nil {
				return err
			}
			resp.Cancelled = append(resp.Cancelled, id)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(resp.Cancelled) > 0 && e.Log != nil {
		e.Log.Printf("cancel: %v cancelled, not cancelled %v", resp.Cancelled, resp.NotCancelled)
	}
	return resp, nil
}
