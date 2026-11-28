// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package ingest

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"mmp/common/payload"
	"mmp/common/proto"
	"mmp/common/refusal"
	"mmp/server/internal/alerts"
	"mmp/server/internal/audit"
	"mmp/server/internal/db"
)

// Logs handles POST /v1/logs (LLD Server 5.6, Common 5.13, R129, R147): every LOGBATCH verified (the device's
// executor key, schema and semantic checks, own device). Stored by identity (device_id, seq): a new seq with its
// entries in one transaction, whatever its order; the same seq with the same digest is a duplicate (acked); with
// another digest it's rejected and audited. A seq at or below devices.log_retired_seq is acked as expired and not
// stored (a replay after retention can't re-insert old entries). dropped > 0 raises a warning alert per batch.
func (in *Ingester) Logs(ctx context.Context, deviceID string, batches []json.RawMessage) (*proto.LogsResponse, error) {
	dev, err := db.GetDevice(ctx, in.DB, deviceID)
	if err != nil {
		return nil, err
	}
	keys, err := executorKey(dev)
	if err != nil {
		return nil, err
	}
	resp := &proto.LogsResponse{AckedSeqs: []int64{}, Rejected: []proto.SeqRejected{}}
	for _, raw := range batches {
		var b payload.LogBatch
		o, _, code, err := in.verify(raw, "LOGBATCH", keys, &b)
		if code == refusal.OK && b.DeviceID != deviceID {
			code, err = refusal.Device, fmt.Errorf("LOGBATCH for device %s on %s's connection", b.DeviceID, deviceID)
		}
		if code != refusal.OK {
			resp.Rejected = append(resp.Rejected, proto.SeqRejected{Seq: b.Seq, Error: string(code) + ": " + err.Error()})
			in.auditReject(ctx, deviceID, "logs.rejected", err)
			continue
		}
		digest := o.DigestString()
		var rejected error
		err = db.Tx(ctx, in.DB, func(tx *sql.Tx) error {
			var retired int64
			if err := tx.QueryRowContext(ctx, "SELECT log_retired_seq FROM devices WHERE device_id = ? FOR UPDATE", deviceID).Scan(&retired); err != nil {
				return err
			}
			if b.Seq <= retired {
				return nil // expired on arrival (R147): acked, not stored
			}
			var seen string
			err := tx.QueryRowContext(ctx, "SELECT digest FROM log_batches WHERE device_id = ? AND seq = ?", deviceID, b.Seq).Scan(&seen)
			switch {
			case err == nil && seen == digest:
				return nil // duplicate after a lost ack
			case err == nil:
				rejected = fmt.Errorf("LOGBATCH seq %d already stored with another digest", b.Seq)
				return audit.Append(ctx, tx, "device:"+deviceID, "logs.digest_mismatch", fmt.Sprintf("%s/%d", deviceID, b.Seq),
					map[string]any{"stored": seen, "received": digest})
			case !errors.Is(err, sql.ErrNoRows):
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO log_batches (device_id, seq, digest, filter_set, entries, dropped_count, dropped, received_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, NOW(6))`, deviceID, b.Seq, digest, b.FilterSet, len(b.Entries), b.DroppedCount, b.Dropped); err != nil {
				return err
			}
			for _, e := range b.Entries {
				fields, _ := json.Marshal(e.Fields)
				if _, err := tx.ExecContext(ctx, `INSERT INTO log_entries (device_id, batch_seq, ts, source, level, message, fields)
					VALUES (?, ?, ?, ?, ?, ?, ?)`, deviceID, b.Seq, e.TS, e.Source, e.Level, e.Message, string(fields)); err != nil {
					return err
				}
			}
			if b.Dropped > 0 || b.DroppedCount > 0 {
				if _, err := alerts.Raise(ctx, tx, "logs_dropped", "warning", deviceID, fmt.Sprintf("logs:%s:%d", deviceID, b.Seq),
					map[string]any{"seq": b.Seq, "dropped_at_daily_cap": b.Dropped, "dropped_by_outbox_cap": b.DroppedCount}); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		if rejected != nil {
			resp.Rejected = append(resp.Rejected, proto.SeqRejected{Seq: b.Seq, Error: rejected.Error()})
			continue
		}
		resp.AckedSeqs = append(resp.AckedSeqs, b.Seq)
	}
	return resp, nil
}

// PruneLogs is the retention of raw logs (3.6, default 90 days): per device, the batches received before the cut
// are removed with their entries, after devices.log_retired_seq is raised to the highest pruned seq (R147). At most
// limit batches per call; it returns how many were removed.
func PruneLogs(ctx context.Context, d *sql.DB, retention time.Duration, limit int) (int, error) {
	cut := time.Now().Add(-retention).UTC().Format("2006-01-02 15:04:05.000000")
	rows, err := d.QueryContext(ctx, `SELECT device_id, MAX(seq), COUNT(*) FROM (SELECT device_id, seq FROM log_batches
		WHERE received_at < ? ORDER BY received_at LIMIT ?) x GROUP BY device_id`, cut, limit)
	if err != nil {
		return 0, err
	}
	type dv struct {
		id     string
		maxSeq int64
		n      int
	}
	var ds []dv
	for rows.Next() {
		var x dv
		if err := rows.Scan(&x.id, &x.maxSeq, &x.n); err != nil {
			rows.Close()
			return 0, err
		}
		ds = append(ds, x)
	}
	rows.Close()
	total := 0
	for _, x := range ds {
		err := db.Tx(ctx, d, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, "UPDATE devices SET log_retired_seq = GREATEST(log_retired_seq, ?) WHERE device_id = ?", x.maxSeq, x.id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "DELETE FROM log_entries WHERE device_id = ? AND batch_seq <= ?", x.id, x.maxSeq); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, "DELETE FROM log_batches WHERE device_id = ? AND seq <= ?", x.id, x.maxSeq)
			return err
		})
		if err != nil {
			return total, err
		}
		total += x.n
	}
	return total, nil
}

// Gaps lists the missing LOGBATCH seqs of a device (V6): from log_retired_seq + 1 to the highest stored seq.
func Gaps(ctx context.Context, q db.Querier, deviceID string, max int) ([]int64, int64, error) {
	var retired, top int64
	if err := q.QueryRowContext(ctx, "SELECT log_retired_seq, COALESCE((SELECT MAX(seq) FROM log_batches WHERE device_id = ?), 0) FROM devices WHERE device_id = ?",
		deviceID, deviceID).Scan(&retired, &top); err != nil {
		return nil, 0, err
	}
	rows, err := q.QueryContext(ctx, "SELECT seq FROM log_batches WHERE device_id = ? AND seq > ? ORDER BY seq", deviceID, retired)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var gaps []int64
	want := retired + 1
	for rows.Next() {
		var s int64
		rows.Scan(&s)
		for ; want < s && len(gaps) < max; want++ {
			gaps = append(gaps, want)
		}
		want = s + 1
	}
	return gaps, top, rows.Err()
}
