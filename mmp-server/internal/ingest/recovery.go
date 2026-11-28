// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package ingest

import (
	"context"
	"database/sql"
	"errors"

	"mmp/common/envelope"
	"mmp/common/payload"
	"mmp/common/proto"
	"mmp/common/refusal"
	"mmp/server/internal/alerts"
	"mmp/server/internal/audit"
	"mmp/server/internal/db"
)

// quarantine is POST /v1/results in recovery mode (LLD Server 11.4, D19): a RESULT signed by the device's executor
// key for this device, schema-valid, goes to results_quarantine (reason recovery) and is acked; its job may be one the
// restored DB doesn't know.
func (in *Ingester) quarantine(ctx context.Context, dev *db.Device, keys map[string]envelope.Key, raw []byte) (*proto.ResultAck, error) {
	var r payload.Result
	if _, _, code, err := in.verify(raw, "RESULT", keys, &r); code != refusal.OK {
		return nil, reject(code, "%v", err)
	}
	if r.DeviceID != dev.ID {
		return nil, reject(refusal.Device, "RESULT for device %s on %s's connection", r.DeviceID, dev.ID)
	}
	if _, err := in.DB.ExecContext(ctx, `INSERT IGNORE INTO results_quarantine (job_id, run_id, state, device_id, reason, received_at, envelope)
		VALUES (?, ?, ?, ?, 'recovery', NOW(6), ?)`, r.JobID, r.RunID, r.State, dev.ID, []byte(raw)); err != nil {
		return nil, err
	}
	return &proto.ResultAck{JobID: r.JobID, RunID: r.RunID, State: r.State}, nil
}

// Promote moves quarantined recovery results into job_results with the full intake checks of 5.6 against the
// restored DB (HLD R218, R220): a result whose job_digest isn't the stored job's stays quarantined with reason
// job_mismatch (audited, alerted); one whose job or task the DB lacks, or that fails a check, stays with reason
// recovery and is audited as unresolved (it proves work after the backup point). It returns promoted and kept.
func (in *Ingester) Promote(ctx context.Context) (int, int, error) {
	rows, err := in.DB.QueryContext(ctx, "SELECT job_id, run_id, state, device_id, envelope FROM results_quarantine WHERE reason = 'recovery' ORDER BY received_at")
	if err != nil {
		return 0, 0, err
	}
	type q struct {
		job, run, state, dev string
		env                  []byte
	}
	var qs []q
	for rows.Next() {
		var x q
		if err := rows.Scan(&x.job, &x.run, &x.state, &x.dev, &x.env); err != nil {
			rows.Close()
			return 0, 0, err
		}
		qs = append(qs, x)
	}
	rows.Close()
	promoted, kept := 0, 0
	for _, x := range qs {
		dev, err := db.GetDevice(ctx, in.DB, x.dev)
		if err != nil {
			kept++
			continue
		}
		keys, err := executorKey(dev)
		if err != nil {
			kept++
			continue
		}
		var r payload.Result
		if _, _, code, _ := in.verify(x.env, "RESULT", keys, &r); code == refusal.OK {
			var digest string
			err := in.DB.QueryRowContext(ctx, "SELECT digest FROM jobs WHERE job_id = ? AND device_id = ?", r.JobID, x.dev).Scan(&digest)
			if err == nil && digest != r.JobDigest {
				err := db.Tx(ctx, in.DB, func(tx *sql.Tx) error {
					if _, err := tx.ExecContext(ctx, "UPDATE results_quarantine SET reason = 'job_mismatch' WHERE job_id = ? AND run_id = ? AND state = ?",
						x.job, x.run, x.state); err != nil {
						return err
					}
					if _, err := alerts.Raise(ctx, tx, "result_job_mismatch", "high", x.dev, "job:"+r.JobID,
						map[string]any{"job_id": r.JobID, "job_digest": r.JobDigest, "stored": digest}); err != nil {
						return err
					}
					return audit.Append(ctx, tx, "device:"+x.dev, "result.job_mismatch", r.JobID, map[string]any{"job_digest": r.JobDigest, "stored": digest, "recovery": true})
				})
				if err != nil {
					return promoted, kept, err
				}
				kept++
				continue
			}
		}
		if _, err := in.result(ctx, dev, keys, x.env); err != nil {
			var re *rejectErr
			if !errors.As(err, &re) {
				return promoted, kept, err
			}
			in.auditReject(ctx, x.dev, "result.unresolved_after_recovery", err)
			kept++
			continue
		}
		if _, err := in.DB.ExecContext(ctx, "DELETE FROM results_quarantine WHERE job_id = ? AND run_id = ? AND state = ? AND reason = 'recovery'",
			x.job, x.run, x.state); err != nil {
			return promoted, kept, err
		}
		promoted++
	}
	return promoted, kept, nil
}
