// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package patchstate

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// Pruned is what one Prune call removed.
type Pruned struct{ Daily, OSChanges, KBs, Installs, FollowUps int }

// Total is the number of rows removed.
func (p Pruned) Total() int { return p.Daily + p.OSChanges + p.KBs + p.Installs + p.FollowUps }

// Full is whether some kind of row hit limit, so another call may find more.
func (p Pruned) Full(limit int) bool {
	return p.Daily >= limit || p.OSChanges >= limit || p.KBs >= limit || p.Installs >= limit || p.FollowUps >= limit
}

func (p Pruned) String() string {
	return fmt.Sprintf("%d daily counts, %d OS changes, %d removed KBs, %d install records, %d closed follow-ups",
		p.Daily, p.OSChanges, p.KBs, p.Installs, p.FollowUps)
}

// Prune is the retention of the patch-status history (docs/patch-status.md "Retention of the history"), run by the
// worker with the retention account. With cut = now - the patch_retention_s option it removes, each kind at most
// limit rows per call:
//   - patch_daily rows of UTC days before the cut's day;
//   - device_os_history rows with at before the cut, except each device's newest row;
//   - device_kbs rows of KBs no longer listed (removed_at set) that were removed before the cut. KBs a device has
//     now (removed_at NULL) are never removed;
//   - kb_installs rows finished before the cut that no device_kbs row still names as its installed_job (the "installed
//     by" of a KB that is kept stays valid);
//   - scan_followups rows that are closed (state not open) with closed_at before the cut. Open wishes are never removed.
//
// device_scan, device_missing and device_os are the current state and are never touched. Rows of a retired device
// follow the same age rules. A call that removed limit rows of some kind may have more: call again.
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
	cutDay := time.Unix(cut, 0).UTC().Format(time.DateOnly)
	cutTime := time.Unix(cut, 0).UTC()
	run := func(n *int, q string, arg any) error {
		res, err := d.ExecContext(ctx, q, arg, limit)
		if err != nil {
			return err
		}
		c, err := res.RowsAffected()
		*n = int(c)
		return err
	}
	if err := run(&p.Daily, "DELETE FROM patch_daily WHERE day < ? LIMIT ?", cutDay); err != nil {
		return p, err
	}
	if err := run(&p.OSChanges, `DELETE FROM device_os_history WHERE at < ?
		AND EXISTS (SELECT 1 FROM device_os_history n WHERE n.device_id = device_os_history.device_id
			AND (n.at > device_os_history.at OR (n.at = device_os_history.at AND n.id > device_os_history.id)))
		LIMIT ?`, cut); err != nil {
		return p, err
	}
	// KBs before their install records, so the records of the rows just removed are free in the same call.
	if err := run(&p.KBs, "DELETE FROM device_kbs WHERE removed_at IS NOT NULL AND removed_at < ? LIMIT ?", cut); err != nil {
		return p, err
	}
	if err := run(&p.Installs, `DELETE FROM kb_installs WHERE finished_at < ?
		AND NOT EXISTS (SELECT 1 FROM device_kbs k WHERE k.device_id = kb_installs.device_id AND k.kb = kb_installs.kb
			AND k.installed_job = kb_installs.job_id)
		LIMIT ?`, cut); err != nil {
		return p, err
	}
	err = run(&p.FollowUps, "DELETE FROM scan_followups WHERE state <> 'open' AND closed_at IS NOT NULL AND closed_at < ? LIMIT ?", cutTime)
	return p, err
}
