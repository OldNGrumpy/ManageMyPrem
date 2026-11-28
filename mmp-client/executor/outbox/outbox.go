// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package outbox is the executor's durable signed outbox (LLD Client 5.6, D23): items are added in the caller's
// transaction, acknowledged by exact ID only, and dead-lettered after 5 rejections, never deleted otherwise.
// RESULTs are never dropped; the buffer caps for LOGBATCH, HEALTH and INVENTORY come with slice 6.
package outbox

import (
	"database/sql"
	"strings"

	"mmp/client/executor/store"
	"mmp/common/ipc"
)

// MaxAttempts before an item is dead-lettered (Common 13).
const MaxAttempts = 5

// Add appends a signed envelope. ref is (job_id, run_id, state) for RESULT, the type's seq for others.
func Add(tx *sql.Tx, typ string, ref []string, env []byte, now int64) error {
	_, err := tx.Exec("INSERT INTO outbox (type, ref, bytes, envelope, created_at) VALUES (?, ?, ?, ?, ?)",
		typ, strings.Join(ref, "/"), len(env), env, now)
	return err
}

// Get returns pending items after since, due now, in seq order, stopping before an item that would pass maxBytes
// (at least one item is always returned, R146).
func Get(q store.Q, since, maxItems, maxBytes, now int64) (*ipc.GetOutboxResp, error) {
	if maxItems <= 0 || maxItems > 1000 {
		maxItems = 1000
	}
	if maxBytes <= 0 || maxBytes > 16<<20 {
		maxBytes = 16 << 20
	}
	rows, err := q.Query(`SELECT seq, attempts, envelope FROM outbox WHERE state = 'pending' AND seq > ? AND next_try_at <= ?
		ORDER BY seq LIMIT ?`, since, now, maxItems)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	resp := &ipc.GetOutboxResp{Items: []ipc.OutboxItem{}, LastSeq: since}
	var total int64
	for rows.Next() {
		var it ipc.OutboxItem
		var env []byte
		if err := rows.Scan(&it.OutboxSeq, &it.Attempts, &env); err != nil {
			return nil, err
		}
		if len(resp.Items) > 0 && total+int64(len(env)) > maxBytes {
			break
		}
		total += int64(len(env))
		it.Envelope = env
		resp.Items = append(resp.Items, it)
		resp.LastSeq = it.OutboxSeq
	}
	return resp, rows.Err()
}

// Ack deletes exactly the listed items (D23).
func Ack(tx *sql.Tx, ids []int64) ([]int64, error) {
	out := []int64{}
	for _, id := range ids {
		res, err := tx.Exec("DELETE FROM outbox WHERE seq = ?", id)
		if err != nil {
			return nil, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			out = append(out, id)
		}
	}
	return out, nil
}

// Reject records a 400/413 rejection: retry with backoff (1 min doubling to 6 h), dead after MaxAttempts.
func Reject(tx *sql.Tx, ids []int64, reason string, now int64) ([]int64, error) {
	dead := []int64{}
	for _, id := range ids {
		var attempts int64
		if err := tx.QueryRow("SELECT attempts FROM outbox WHERE seq = ? AND state = 'pending'", id).Scan(&attempts); err != nil {
			continue
		}
		attempts++
		state, delay := "pending", int64(60)<<min(attempts-1, 9)
		if delay > 6*3600 {
			delay = 6 * 3600
		}
		if attempts >= MaxAttempts {
			state = "dead"
			dead = append(dead, id)
		}
		if _, err := tx.Exec("UPDATE outbox SET attempts = ?, state = ?, next_try_at = ?, last_error = ? WHERE seq = ?",
			attempts, state, now+delay, reason, id); err != nil {
			return nil, err
		}
	}
	return dead, nil
}

// Stats is STATUS.outbox: pending items and bytes, dropped logs (slice 6), dead-lettered items.
func Stats(q store.Q) (items, bytes, rejected int64, err error) {
	err = q.QueryRow(`SELECT COALESCE(SUM(state = 'pending'), 0), COALESCE(SUM(CASE WHEN state = 'pending' THEN bytes END), 0),
		COALESCE(SUM(state = 'dead'), 0) FROM outbox`).Scan(&items, &bytes, &rejected)
	return
}
