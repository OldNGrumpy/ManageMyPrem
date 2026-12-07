// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package patchstate

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"mmp/common/canon"
	"mmp/common/envelope"
	"mmp/common/payload"
	"mmp/server/internal/db"
)

// BackfillStats is what Backfill did.
type BackfillStats struct {
	Devices     int // devices given scan state from their results
	Results     int // results read
	Inventories int // inventories read
}

func (s BackfillStats) String() string {
	return fmt.Sprintf("%d results of %d devices, %d inventories", s.Results, s.Devices, s.Inventories)
}

// Backfill fills the patch state of devices that have none from rows the intake already stored and verified:
// job_results of scan and install tasks (structured_valid as stored at intake; older rows than this change never
// had patchstate run on them) and inventory_latest. A device is backfilled from its results when it has no
// device_scan row, and from its inventory when it has no device_os row; each device in one transaction, replaying
// the intake functions, which are idempotent (an older or equal scan, a repeated install, an inventory seq at or
// below the processed one change nothing), so a run racing live intake or a second run changes nothing. Old
// inventories aren't kept: KB history starts at the backfilled inventory, whose KBs are the baseline.
func Backfill(ctx context.Context, d *sql.DB) (BackfillStats, error) {
	var st BackfillStats
	actions, err := taskActions(ctx, d)
	if err != nil {
		return st, err
	}
	if len(actions) > 0 {
		devs, err := strings1(ctx, d, "SELECT d.device_id FROM devices d LEFT JOIN device_scan s ON s.device_id = d.device_id WHERE s.device_id IS NULL ORDER BY d.device_id")
		if err != nil {
			return st, err
		}
		digests := make([]any, 0, len(actions))
		for dg := range actions {
			digests = append(digests, dg)
		}
		for _, dev := range devs {
			n, err := backfillResults(ctx, d, dev, actions, digests)
			if err != nil {
				return st, fmt.Errorf("patchstate: backfill of %s: %w", dev, err)
			}
			if n > 0 {
				st.Devices++
				st.Results += n
			}
		}
	}
	devs, err := strings1(ctx, d, "SELECT i.device_id FROM inventory_latest i LEFT JOIN device_os o ON o.device_id = i.device_id WHERE o.device_id IS NULL ORDER BY i.device_id")
	if err != nil {
		return st, err
	}
	for _, dev := range devs {
		err := db.Tx(ctx, d, func(tx *sql.Tx) error {
			var seq, at int64
			var sections string
			if err := tx.QueryRowContext(ctx, "SELECT seq, collected_at, sections FROM inventory_latest WHERE device_id = ?", dev).Scan(&seq, &at, &sections); err != nil {
				return err
			}
			return Inventory(ctx, tx, dev, seq, at, []byte(sections))
		})
		if err != nil {
			return st, fmt.Errorf("patchstate: backfill of %s's inventory: %w", dev, err)
		}
		st.Inventories++
	}
	return st, nil
}

// taskActions maps the digests of the built-in tasks patchstate reads to their action.
func taskActions(ctx context.Context, d *sql.DB) (map[string]string, error) {
	rows, err := d.QueryContext(ctx, "SELECT digest, envelope FROM catalog_items WHERE kind = 'TASK'")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var dg string
		var env []byte
		if err := rows.Scan(&dg, &env); err != nil {
			return nil, err
		}
		var t payload.Task
		if db.PayloadOf(env, &t) == nil && t.Kind == "builtin" && Relevant(t.Action) {
			out[dg] = t.Action
		}
	}
	return out, rows.Err()
}

func backfillResults(ctx context.Context, d *sql.DB, dev string, actions map[string]string, digests []any) (int, error) {
	n := 0
	err := db.Tx(ctx, d, func(tx *sql.Tx) error {
		n = 0
		rows, err := tx.QueryContext(ctx, `SELECT r.job_id, r.run_id, r.state, COALESCE(r.refusal_code, ''), COALESCE(r.structured_valid, 0),
			UNIX_TIMESTAMP(r.received_at), r.envelope, j.task_digest FROM job_results r JOIN jobs j ON j.job_id = r.job_id
			WHERE r.device_id = ? AND j.device_id = r.device_id AND r.state <> 'queued' AND j.task_digest IN (`+marks(len(digests))+`)
			ORDER BY r.received_at`, append([]any{dev}, digests...)...)
		if err != nil {
			return err
		}
		var ins []ResultIn
		for rows.Next() {
			var in ResultIn
			var env []byte
			var digest string
			var received float64
			if err := rows.Scan(&in.JobID, &in.RunID, &in.State, &in.RefusalCode, &in.Valid, &received, &env, &digest); err != nil {
				rows.Close()
				return err
			}
			in.ReceivedAt = time.Unix(int64(received), int64((received-float64(int64(received)))*1e9))
			in.DeviceID, in.Action = dev, actions[digest]
			tree, res, err := storedResult(env)
			if err != nil || res.DeviceID != dev || res.JobID != in.JobID {
				continue // stored by the intake after verification; unreadable now means skip, not guess
			}
			if res.FinishedAt != nil {
				in.FinishedAt = *res.FinishedAt
			}
			in.Structured = tree["structured"]
			ins = append(ins, in)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, in := range ins {
			if err := Result(ctx, tx, in); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	return n, err
}

// storedResult parses a stored RESULT envelope (verified at intake) into its payload tree and fields.
func storedResult(env []byte) (map[string]any, *payload.Result, error) {
	var e envelope.Envelope
	if err := canon.Decode(env, &e); err != nil {
		return nil, nil, err
	}
	p, err := envelope.B64.DecodeString(e.Payload)
	if err != nil {
		return nil, nil, err
	}
	v, err := canon.Parse(p)
	if err != nil {
		return nil, nil, err
	}
	tree, ok := v.(map[string]any)
	if !ok {
		return nil, nil, fmt.Errorf("patchstate: RESULT payload not an object")
	}
	var r payload.Result
	if err := canon.Decode(p, &r); err != nil {
		return nil, nil, err
	}
	return tree, &r, nil
}

// strings1 runs a query returning one string column.
func strings1(ctx context.Context, d *sql.DB, q string, args ...any) ([]string, error) {
	rows, err := d.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
