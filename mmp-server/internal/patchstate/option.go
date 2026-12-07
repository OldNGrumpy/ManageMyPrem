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

// The option "a scan is too old after" (server_options.scan_max_age_s): a device whose newest successful scan is
// older is scan_too_old whatever its counts say.
const (
	OptScanMaxAge     = "scan_max_age_s"
	DefaultScanMaxAge = 259200   // 3 days
	MinScanMaxAge     = 3600     // 1 hour
	MaxScanMaxAge     = 31536000 // 365 days
)

// ErrOptionRange is a value outside MinScanMaxAge..MaxScanMaxAge.
var ErrOptionRange = fmt.Errorf("patchstate: %s must be %d..%d seconds", OptScanMaxAge, MinScanMaxAge, MaxScanMaxAge)

// Option returns scan_max_age_s: the stored value, or the default when none is stored (or the stored one is out of
// range, which SetOption never writes).
func Option(ctx context.Context, q db.Querier) (int64, error) {
	var v string
	err := q.QueryRowContext(ctx, "SELECT value FROM server_options WHERE name = ?", OptScanMaxAge).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultScanMaxAge, nil
	}
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < MinScanMaxAge || n > MaxScanMaxAge {
		return DefaultScanMaxAge, nil
	}
	return n, nil
}

// SetOption stores scan_max_age_s after validation and appends an option.set audit row (old and new value) in the
// same transaction. actor is the audit actor (e.g. "user:<name>").
func SetOption(ctx context.Context, d *sql.DB, actor string, seconds int64) error {
	if seconds < MinScanMaxAge || seconds > MaxScanMaxAge {
		return ErrOptionRange
	}
	return db.Tx(ctx, d, func(tx *sql.Tx) error {
		old, err := Option(ctx, tx)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO server_options (name, value, updated_by, updated_at) VALUES (?, ?, ?, NOW(6))
			ON DUPLICATE KEY UPDATE value = VALUES(value), updated_by = VALUES(updated_by), updated_at = VALUES(updated_at)`,
			OptScanMaxAge, strconv.FormatInt(seconds, 10), actor); err != nil {
			return err
		}
		return audit.Append(ctx, tx, actor, "option.set", OptScanMaxAge, map[string]any{"old": old, "value": seconds})
	})
}
