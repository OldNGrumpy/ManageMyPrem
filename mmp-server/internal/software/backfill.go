// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package software

import (
	"context"
	"database/sql"
	"fmt"

	"mmp/common/payload"
	"mmp/server/internal/db"
)

// BackfillStats is what Backfill did.
type BackfillStats struct {
	Inventories int // stored inventories read as a device's baseline
	Jobs        int // finished software-changing jobs remembered from stored results
}

func (s BackfillStats) String() string {
	return fmt.Sprintf("%d inventories, %d jobs", s.Inventories, s.Jobs)
}

// Backfill fills what the intake would have written, from rows it already stored and verified, once per worker
// start: each device whose stored inventory (inventory_latest) carries packages or programs but has no
// device_software_state row gets its baseline from it, each in its own transaction; and every finished pkg.upgrade
// or wua.install RESULT not yet in software_jobs is added. Both replay the intake functions, which are idempotent
// (an inventory seq at or below the processed one and a known job change nothing), so a second run, or one racing
// live intake, changes nothing. Old inventories aren't kept: history starts at the backfilled inventory.
func Backfill(ctx context.Context, d *sql.DB) (BackfillStats, error) {
	var st BackfillStats
	devs, err := strings1(ctx, d, `SELECT i.device_id FROM inventory_latest i WHERE NOT EXISTS (SELECT 1 FROM device_software_state s
		WHERE s.device_id = i.device_id) AND JSON_CONTAINS_PATH(i.sections, 'one', '$.packages', '$.programs') ORDER BY i.device_id`)
	if err != nil {
		return st, err
	}
	for _, dev := range devs {
		err := db.Tx(ctx, d, func(tx *sql.Tx) error {
			var seq, at int64
			var sections string
			if err := tx.QueryRowContext(ctx, "SELECT seq, collected_at, sections FROM inventory_latest WHERE device_id = ?", dev).Scan(&seq, &at,
				&sections); err != nil {
				return err
			}
			return Inventory(ctx, tx, dev, seq, at, []byte(sections))
		})
		if err != nil {
			return st, fmt.Errorf("software: backfill of %s's inventory: %w", dev, err)
		}
		st.Inventories++
	}
	n, err := backfillJobs(ctx, d)
	st.Jobs = n
	return st, err
}

// backfillJobs adds the finished RESULTs of built-in pkg.upgrade and wua.install tasks that software_jobs lacks.
func backfillJobs(ctx context.Context, d *sql.DB) (int, error) {
	rows, err := d.QueryContext(ctx, "SELECT digest, envelope FROM catalog_items WHERE kind = 'TASK'")
	if err != nil {
		return 0, err
	}
	actions := map[string]string{}
	for rows.Next() {
		var dg string
		var env []byte
		if err := rows.Scan(&dg, &env); err != nil {
			rows.Close()
			return 0, err
		}
		var t payload.Task
		if db.PayloadOf(env, &t) == nil && t.Kind == "builtin" && JobKind(t.Action) != "" {
			actions[dg] = t.Action
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(actions) == 0 {
		return 0, err
	}
	args := make([]any, 0, len(actions))
	marks := ""
	for dg := range actions {
		args = append(args, dg)
		if marks != "" {
			marks += ", "
		}
		marks += "?"
	}
	type found struct {
		dev, job, action   string
		finished, received int64
	}
	rows, err = d.QueryContext(ctx, `SELECT r.device_id, r.job_id, j.task_digest, UNIX_TIMESTAMP(r.received_at), r.envelope FROM job_results r
		JOIN jobs j ON j.job_id = r.job_id AND j.device_id = r.device_id LEFT JOIN software_jobs s ON s.job_id = r.job_id
		WHERE r.state = 'finished' AND s.job_id IS NULL AND j.task_digest IN (`+marks+`) ORDER BY r.received_at`, args...)
	if err != nil {
		return 0, err
	}
	var fs []found
	for rows.Next() {
		var f found
		var digest string
		var received float64
		var env []byte
		if err := rows.Scan(&f.dev, &f.job, &digest, &received, &env); err != nil {
			rows.Close()
			return 0, err
		}
		f.action, f.received = actions[digest], int64(received)
		var r payload.Result
		if db.PayloadOf(env, &r) != nil || r.JobID != f.job || r.DeviceID != f.dev {
			continue // stored after verification; unreadable now means skip, not guess
		}
		if r.FinishedAt != nil {
			f.finished = *r.FinishedAt
		}
		fs = append(fs, f)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, f := range fs {
		if err := db.Tx(ctx, d, func(tx *sql.Tx) error {
			return Result(ctx, tx, f.dev, f.job, f.action, "finished", f.finished, f.received)
		}); err != nil {
			return 0, err
		}
	}
	return len(fs), nil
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
