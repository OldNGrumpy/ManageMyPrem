// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package standingwatch

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"

	"mmp/server/internal/audit"
	"mmp/server/internal/db"
)

// OptWarnDays is the server option "warn about a standing approval this many days before it expires" (server_options,
// set in the GUI). A missing row, or a stored value out of range (which the setter never writes), means the default.
const (
	OptWarnDays     = "standing_warn_days"
	DefaultWarnDays = 7
	MinWarnDays     = 1
	MaxWarnDays     = 60
)

// ErrWarnDaysRange is a value outside MinWarnDays..MaxWarnDays.
var ErrWarnDaysRange = fmt.Errorf("standingwatch: %s must be %d..%d days", OptWarnDays, MinWarnDays, MaxWarnDays)

// WarnDays returns standing_warn_days: the stored value, or the default.
func WarnDays(ctx context.Context, q db.Querier) (int64, error) {
	var v string
	err := q.QueryRowContext(ctx, "SELECT value FROM server_options WHERE name = ?", OptWarnDays).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultWarnDays, nil
	}
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < MinWarnDays || n > MaxWarnDays {
		return DefaultWarnDays, nil
	}
	return n, nil
}

// SetWarnDays stores standing_warn_days after validation and appends an option.set audit row (old and new value,
// the effective ones) in the same transaction.
func SetWarnDays(ctx context.Context, d *sql.DB, actor string, days int64) error {
	if days < MinWarnDays || days > MaxWarnDays {
		return ErrWarnDaysRange
	}
	return db.Tx(ctx, d, func(tx *sql.Tx) error {
		old, err := WarnDays(ctx, tx)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO server_options (name, value, updated_by, updated_at) VALUES (?, ?, ?, NOW(6))
			ON DUPLICATE KEY UPDATE value = VALUES(value), updated_by = VALUES(updated_by), updated_at = VALUES(updated_at)`,
			OptWarnDays, strconv.FormatInt(days, 10), actor); err != nil {
			return err
		}
		return audit.Append(ctx, tx, actor, "option.set", OptWarnDays, map[string]any{"old": old, "value": days})
	})
}
