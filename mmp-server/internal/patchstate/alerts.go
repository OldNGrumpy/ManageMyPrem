// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package patchstate

// Patch alerts (docs/patch-status.md): the worker raises scan_too_old and missing_critical per device when the
// device enters that status, and resolves the alert when it has left it (or is no longer active). A device has at
// most one alert of a kind that isn't resolved, so nothing repeats while it stays in the state, acknowledged or not;
// a device that leaves and enters again gets a new alert. One exception: a missing_critical alert is not resolved
// when the device's scan only went stale (scan_too_old with critical updates in its stored scan); it closes on
// evidence, a newer scan without them. alerts is unique on (kind, object_ref), so each episode carries its start
// time in object_ref.

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"strconv"
	"time"

	"mmp/server/internal/alerts"
)

// Alert kinds of this package and their severities.
const (
	AlertScanTooOld      = "scan_too_old"
	AlertMissingCritical = "missing_critical"
)

var alertKinds = []struct{ kind, status, severity string }{
	{AlertScanTooOld, StatusScanTooOld, "warning"},
	{AlertMissingCritical, StatusMissingCritical, "critical"},
}

// Alerter raises and resolves the patch alerts.
type Alerter struct {
	DB  *sql.DB
	Now func() time.Time
	Log *log.Logger
}

// Tick compares the fleet's statuses with the alerts and returns how many alerts it raised and resolved. It reads the
// fleet (two queries) and the unresolved alerts of the two kinds (one), and writes in one transaction.
func (a *Alerter) Tick(ctx context.Context) (raised, resolved int, err error) {
	now := a.Now()
	fleet, err := Fleet(ctx, a.DB, now)
	if err != nil {
		return 0, 0, err
	}
	maxAge, err := Option(ctx, a.DB)
	if err != nil {
		return 0, 0, err
	}
	rows, err := a.DB.QueryContext(ctx, `SELECT kind, device_id FROM alerts WHERE kind IN (?, ?) AND state <> 'resolved' AND device_id IS NOT NULL`,
		AlertScanTooOld, AlertMissingCritical)
	if err != nil {
		return 0, 0, err
	}
	have := map[[2]string]bool{}
	for rows.Next() {
		var k, d string
		if err := rows.Scan(&k, &d); err != nil {
			rows.Close()
			return 0, 0, err
		}
		have[[2]string{k, d}] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, 0, err
	}
	in := map[[2]string]*DeviceRow{}
	for i := range fleet {
		for _, k := range alertKinds {
			if fleet[i].Status == k.status {
				in[[2]string{k.kind, fleet[i].DeviceID}] = &fleet[i]
			}
		}
	}
	// A missing_critical alert needs evidence to close: while the device's scan is too old, its stored scan still
	// lists critical security updates, so the alert stays open next to scan_too_old. A fresh scan without them (or
	// the device leaving the active fleet) resolves it.
	for i := range fleet {
		r := &fleet[i]
		key := [2]string{AlertMissingCritical, r.DeviceID}
		if have[key] && r.Status == StatusScanTooOld && r.Scan != nil && r.Scan.Critical != nil && *r.Scan.Critical > 0 {
			in[key] = r
		}
	}
	var todo bool
	for key := range in {
		todo = todo || !have[key]
	}
	for key := range have {
		todo = todo || in[key] == nil
	}
	if !todo {
		return 0, 0, nil
	}
	tx, err := a.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()
	for _, k := range alertKinds {
		for key, r := range in {
			if key[0] != k.kind || have[key] {
				continue
			}
			text, data := alertText(k.kind, r, maxAge)
			data["text"] = text
			ref := "device:" + r.DeviceID + "@" + strconv.FormatInt(now.Unix(), 10)
			ok, err := alerts.Raise(ctx, tx, k.kind, k.severity, r.DeviceID, ref, data)
			if err != nil {
				return 0, 0, err
			}
			if ok {
				raised++
			}
		}
	}
	for key := range have {
		if in[key] != nil {
			continue
		}
		res, err := tx.ExecContext(ctx, `UPDATE alerts SET state = 'resolved' WHERE kind = ? AND device_id = ? AND state <> 'resolved'`, key[0], key[1])
		if err != nil {
			return 0, 0, err
		}
		n, _ := res.RowsAffected()
		resolved += int(n)
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	return raised, resolved, nil
}

func utc(t int64) string { return time.Unix(t, 0).UTC().Format("2006-01-02 15:04 UTC") }

// alertText words an alert: the host, the counts and the time of the newest scan, and the same as data.
func alertText(kind string, r *DeviceRow, maxAge int64) (string, map[string]any) {
	host := r.Hostname
	if host == "" {
		host = r.DeviceID
	}
	sc := r.Scan
	data := map[string]any{"host": host, "scan_at": sc.ScannedAt, "total": sc.Total}
	plus := ""
	if !sc.Exact {
		plus = "+"
	}
	if kind == AlertScanTooOld {
		data["max_age_s"] = maxAge
		days := strconv.FormatFloat(float64(maxAge)/86400, 'f', -1, 64)
		return fmt.Sprintf("%s: last scan %s, more than %s days ago; its numbers are no longer trusted", host, utc(sc.ScannedAt), days), data
	}
	var crit, sec int64
	if sc.Critical != nil {
		crit = *sc.Critical
	}
	if sc.Security != nil {
		sec = *sc.Security
	}
	data["critical"], data["security"] = crit, sec
	return fmt.Sprintf("%s: %d%s %s and %d%s %s updates missing (%d%s in all); last scan %s", host, crit, plus, GroupCritical, sec, plus, GroupSecurity,
		sc.Total, plus, utc(sc.ScannedAt)), data
}
