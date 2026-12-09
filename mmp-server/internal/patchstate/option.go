// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package patchstate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"

	"mmp/server/internal/audit"
	"mmp/server/internal/db"
)

// Server-side options in server_options, set in the GUI. A missing row (or a stored value out of range, which the
// setters never write) means the default.
const (
	// OptScanMaxAge is "a scan is too old after": a device whose newest successful scan is older is scan_too_old
	// whatever its counts say.
	OptScanMaxAge     = "scan_max_age_s"
	DefaultScanMaxAge = 259200   // 3 days
	MinScanMaxAge     = 3600     // 1 hour
	MaxScanMaxAge     = 31536000 // 365 days

	// OptScanAfterInstall is "scan after an install": the worker creates a scan job after an update install (and
	// after a restart that completes one) on the device (followup.go). Stored as "1" / "0"; default on.
	OptScanAfterInstall     = "scan_after_install"
	DefaultScanAfterInstall = true

	// OptRetention is "keep the patch-status history for": seconds. Daily counts, OS changes, removed KBs, the install
	// records they cite and closed scan follow-ups older than this are removed by Prune (retention.go); the current
	// state never is. Default 180 days.
	OptRetention     = "patch_retention_s"
	DefaultRetention = 180 * 86400  // 180 days
	MinRetention     = 30 * 86400   // 30 days (the Overview chart needs 14)
	MaxRetention     = 3650 * 86400 // 10 years
)

// ErrRetentionRange is a value outside MinRetention..MaxRetention.
var ErrRetentionRange = fmt.Errorf("patchstate: %s must be %d..%d seconds", OptRetention, MinRetention, MaxRetention)

// ErrOptionRange is a value outside MinScanMaxAge..MaxScanMaxAge.
var ErrOptionRange = fmt.Errorf("patchstate: %s must be %d..%d seconds", OptScanMaxAge, MinScanMaxAge, MaxScanMaxAge)

// option reads one stored option; ok false when none is stored.
func option(ctx context.Context, q db.Querier, name string) (string, bool, error) {
	var v string
	err := q.QueryRowContext(ctx, "SELECT value FROM server_options WHERE name = ?", name).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return v, err == nil, err
}

// setOption stores one option and appends an option.set audit row with the old and new value (as read by get, so
// the audit shows effective values, defaults included), in one transaction. actor is the audit actor (e.g.
// "user:<name>").
func setOption(ctx context.Context, d *sql.DB, actor, name, value string, newValue any, get func(db.Querier) (any, error)) error {
	return db.Tx(ctx, d, func(tx *sql.Tx) error {
		old, err := get(tx)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO server_options (name, value, updated_by, updated_at) VALUES (?, ?, ?, NOW(6))
			ON DUPLICATE KEY UPDATE value = VALUES(value), updated_by = VALUES(updated_by), updated_at = VALUES(updated_at)`,
			name, value, actor); err != nil {
			return err
		}
		return audit.Append(ctx, tx, actor, "option.set", name, map[string]any{"old": old, "value": newValue})
	})
}

// Option returns scan_max_age_s: the stored value, or the default.
func Option(ctx context.Context, q db.Querier) (int64, error) {
	v, ok, err := option(ctx, q, OptScanMaxAge)
	if err != nil {
		return 0, err
	}
	if !ok {
		return DefaultScanMaxAge, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < MinScanMaxAge || n > MaxScanMaxAge {
		return DefaultScanMaxAge, nil
	}
	return n, nil
}

// SetOption stores scan_max_age_s after validation and appends an option.set audit row (old and new value) in the
// same transaction.
func SetOption(ctx context.Context, d *sql.DB, actor string, seconds int64) error {
	if seconds < MinScanMaxAge || seconds > MaxScanMaxAge {
		return ErrOptionRange
	}
	return setOption(ctx, d, actor, OptScanMaxAge, strconv.FormatInt(seconds, 10), seconds,
		func(q db.Querier) (any, error) { return Option(ctx, q) })
}

// ScanAfterInstall returns scan_after_install: the stored value, or the default (on).
func ScanAfterInstall(ctx context.Context, q db.Querier) (bool, error) {
	v, ok, err := option(ctx, q, OptScanAfterInstall)
	if err != nil {
		return false, err
	}
	if !ok {
		return DefaultScanAfterInstall, nil
	}
	switch v {
	case "1":
		return true, nil
	case "0":
		return false, nil
	}
	return DefaultScanAfterInstall, nil
}

// SetScanAfterInstall turns scan_after_install on or off and appends an option.set audit row (old and new value) in
// the same transaction. Turning it off also stops follow-ups already wanted: the worker closes them unused.
func SetScanAfterInstall(ctx context.Context, d *sql.DB, actor string, on bool) error {
	v := "0"
	if on {
		v = "1"
	}
	return setOption(ctx, d, actor, OptScanAfterInstall, v, on,
		func(q db.Querier) (any, error) { return ScanAfterInstall(ctx, q) })
}

// Retention returns patch_retention_s: the stored value, or the default.
func Retention(ctx context.Context, q db.Querier) (int64, error) {
	v, ok, err := option(ctx, q, OptRetention)
	if err != nil {
		return 0, err
	}
	if !ok {
		return DefaultRetention, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < MinRetention || n > MaxRetention {
		return DefaultRetention, nil
	}
	return n, nil
}

// SetRetention stores patch_retention_s after validation and appends an option.set audit row (old and new value) in
// the same transaction.
func SetRetention(ctx context.Context, d *sql.DB, actor string, seconds int64) error {
	if seconds < MinRetention || seconds > MaxRetention {
		return ErrRetentionRange
	}
	return setOption(ctx, d, actor, OptRetention, strconv.FormatInt(seconds, 10), seconds,
		func(q db.Querier) (any, error) { return Retention(ctx, q) })
}
