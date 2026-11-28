// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package alerts raises alerts (LLD Server 10) in the caller's transaction, at most one per (kind, object). Slice 1
// stores them; lifecycle, routing and notification come with slice 7.
package alerts

import (
	"context"
	"database/sql"
	"encoding/json"
)

// Raise inserts an alert unless one of the same kind is already recorded for ref; it reports whether it was new.
func Raise(ctx context.Context, tx *sql.Tx, kind, severity, deviceID, ref string, data map[string]any) (bool, error) {
	if data == nil {
		data = map[string]any{}
	}
	d, err := json.Marshal(data)
	if err != nil {
		return false, err
	}
	res, err := tx.ExecContext(ctx, `INSERT IGNORE INTO alerts (kind, severity, device_id, object_ref, data, created_at)
		VALUES (?, ?, ?, ?, ?, NOW(6))`, kind, severity, sql.NullString{String: deviceID, Valid: deviceID != ""}, ref, string(d))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}
