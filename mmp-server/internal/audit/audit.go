// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package audit appends to the hash-chained audit log (LLD Server 11.1) inside the caller's transaction. Slice 1
// has the chain only; signed checkpoints, exporters and retention come in slice 7.
package audit

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
)

// Append adds one event: hash = SHA-256(prev_hash | ts | actor | action | object_ref | data). The last row is
// locked, so concurrent appends serialize.
func Append(ctx context.Context, tx *sql.Tx, actor, action, ref string, data map[string]any) error {
	if data == nil {
		data = map[string]any{}
	}
	d, err := json.Marshal(data)
	if err != nil {
		return err
	}
	prev := strings.Repeat("0", 64)
	err = tx.QueryRowContext(ctx, "SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1 FOR UPDATE").Scan(&prev)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	ts := time.Now().UTC().Format("2006-01-02 15:04:05.000000")
	h := sha256.Sum256([]byte(strings.Join([]string{prev, ts, actor, action, ref, string(d)}, "|")))
	_, err = tx.ExecContext(ctx, "INSERT INTO audit_log (ts, actor, action, object_ref, data, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?, ?)",
		ts, actor, action, ref, string(d), prev, hex.EncodeToString(h[:]))
	return err
}
