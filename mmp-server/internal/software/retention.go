// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package software

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"time"

	"mmp/server/internal/audit"
	"mmp/server/internal/db"
)

// OptRetention is the server option "keep installed-software history for": seconds, stored in server_options and set
// in the GUI like patchstate's scan_max_age_s. A missing row (or a stored value out of range, which SetRetention
// never writes) means the default.
const (
	OptRetention     = "software_retention_s"
	DefaultRetention = 180 * 86400  // 180 days
	MinRetention     = 30 * 86400   // 30 days
	MaxRetention     = 3650 * 86400 // 10 years
)

// ErrRetentionRange is a value outside MinRetention..MaxRetention.
var ErrRetentionRange = fmt.Errorf("software: %s must be %d..%d seconds", OptRetention, MinRetention, MaxRetention)

// Retention returns software_retention_s: the stored value, or the default.
func Retention(ctx context.Context, q db.Querier) (int64, error) {
	var v string
	err := q.QueryRowContext(ctx, "SELECT value FROM server_options WHERE name = ?", OptRetention).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultRetention, nil
	}
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < MinRetention || n > MaxRetention {
		return DefaultRetention, nil
	}
	return n, nil
}

// SetRetention stores software_retention_s after validation and appends an option.set audit row (old and new
// value, as read by Retention) in the same transaction. actor is the audit actor (e.g. "user:<name>").
func SetRetention(ctx context.Context, d *sql.DB, actor string, seconds int64) error {
	if seconds < MinRetention || seconds > MaxRetention {
		return ErrRetentionRange
	}
	return db.Tx(ctx, d, func(tx *sql.Tx) error {
		old, err := Retention(ctx, tx)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO server_options (name, value, updated_by, updated_at) VALUES (?, ?, ?, NOW(6))
			ON DUPLICATE KEY UPDATE value = VALUES(value), updated_by = VALUES(updated_by), updated_at = VALUES(updated_at)`,
			OptRetention, strconv.FormatInt(seconds, 10), actor); err != nil {
			return err
		}
		return audit.Append(ctx, tx, actor, "option.set", OptRetention, map[string]any{"old": old, "value": seconds})
	})
}

// Pruned is what one Prune call removed.
type Pruned struct{ Changes, Versions, Jobs int }

// Total is the number of rows removed.
func (p Pruned) Total() int { return p.Changes + p.Versions + p.Jobs }

func (p Pruned) String() string {
	return fmt.Sprintf("%d changes, %d removed versions, %d jobs", p.Changes, p.Versions, p.Jobs)
}

// Prune is the retention of the installed-software history (docs/patch-status.md "Installed software"), run by the
// worker with the retention account. With cut = now - the software_retention_s option it removes, each at most limit
// rows per call:
//   - software_changes rows with seen_at before the cut;
//   - device_software rows of versions that are no longer installed and were removed before the cut. Rows of
//     installed versions (removed_at NULL) are never removed, nor is device_software_state, so what a device has now
//     and when it first had it stay;
//   - software_jobs rows finished before the cut that no longer serve as "likely by": not inside the window
//     (prev_seen_at, seen_at] of a change still stored, and not after the device's newest processed inventory of that
//     kind (the next change's window will start there, however long ago that was).
//
// Rows of a retired device follow the same age rule. A call that removed limit rows of some kind may have more to
// remove: call again.
func Prune(ctx context.Context, d *sql.DB, now time.Time, limit int) (Pruned, error) {
	var p Pruned
	if limit <= 0 {
		return p, nil
	}
	ret, err := Retention(ctx, d)
	if err != nil {
		return p, err
	}
	cut := now.Unix() - ret
	run := func(n *int, q string) error {
		res, err := d.ExecContext(ctx, q, cut, limit)
		if err != nil {
			return err
		}
		c, err := res.RowsAffected()
		*n = int(c)
		return err
	}
	// Changes first, so the jobs of the changes just removed are free in the same call.
	if err := run(&p.Changes, "DELETE FROM software_changes WHERE seen_at < ? LIMIT ?"); err != nil {
		return p, err
	}
	if err := run(&p.Versions, "DELETE FROM device_software WHERE removed_at IS NOT NULL AND removed_at < ? LIMIT ?"); err != nil {
		return p, err
	}
	err = run(&p.Jobs, `DELETE FROM software_jobs WHERE finished_at < ?
		AND NOT EXISTS (SELECT 1 FROM software_changes c WHERE c.device_id = software_jobs.device_id AND c.kind = software_jobs.kind
			AND c.prev_seen_at < software_jobs.finished_at AND software_jobs.finished_at <= c.seen_at)
		AND NOT EXISTS (SELECT 1 FROM device_software_state s WHERE s.device_id = software_jobs.device_id AND s.kind = software_jobs.kind
			AND s.seen_at < software_jobs.finished_at)
		LIMIT ?`)
	return p, err
}
