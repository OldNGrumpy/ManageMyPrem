// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package ingest

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"mmp/common/payload"
	"mmp/common/proto"
	"mmp/common/refusal"
	"mmp/server/internal/db"
	"mmp/server/internal/patchstate"
	"mmp/server/internal/software"
)

// Health handles POST /v1/health (5.6, R164), the slice-4 minimum the rollout gate needs: each sample is verified
// with the device's executor key; one with a seq above devices.seq_health replaces health_latest and raises
// seq_health in one transaction; one at or below it is acked without being stored (a duplicate after a lost ack, or
// an older sample, never overwrites a newer one). health_metrics (every sample) comes with slice 6.
func (in *Ingester) Health(ctx context.Context, deviceID string, samples []json.RawMessage) (*proto.HealthResponse, error) {
	dev, err := db.GetDevice(ctx, in.DB, deviceID)
	if err != nil {
		return nil, err
	}
	keys, err := executorKey(dev)
	if err != nil {
		return nil, err
	}
	resp := &proto.HealthResponse{AckedSeqs: []int64{}, Rejected: []proto.SeqRejected{}}
	for _, raw := range samples {
		var h payload.Health
		_, _, code, err := in.verify(raw, "HEALTH", keys, &h)
		if code == refusal.OK && h.DeviceID != deviceID {
			code, err = refusal.Device, fmt.Errorf("HEALTH for device %s on %s's connection", h.DeviceID, deviceID)
		}
		if code != refusal.OK {
			resp.Rejected = append(resp.Rejected, proto.SeqRejected{Seq: h.Seq, Error: string(code) + ": " + err.Error()})
			in.auditReject(ctx, deviceID, "health.rejected", err)
			continue
		}
		services, _ := json.Marshal(h.Services)
		err = db.Tx(ctx, in.DB, func(tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, "UPDATE devices SET seq_health = ? WHERE device_id = ? AND seq_health < ?", h.Seq, deviceID, h.Seq)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return nil // at or below the stored seq: acked, not stored
			}
			_, err = tx.ExecContext(ctx, `REPLACE INTO health_latest (device_id, seq, collected_at, boot_id, boot_time, services,
				received_at, envelope) VALUES (?, ?, ?, ?, ?, ?, NOW(6), ?)`, deviceID, h.Seq, h.CollectedAt, h.Boot.ID, h.Boot.Time,
				string(services), []byte(raw))
			return err
		})
		if err != nil {
			return nil, err
		}
		resp.AckedSeqs = append(resp.AckedSeqs, h.Seq)
	}
	return resp, nil
}

// ErrNeedFull is the 409 {need_full: true} answer to an INVENTORY (Common 5.13).
var ErrNeedFull = errors.New("ingest: INVENTORY needs a full snapshot")

// Inventory handles POST /v1/inventory (5.6, Common 5.13): same (device, seq) and digest already accepted →
// duplicate, acked; full with a newer seq → replaces; delta whose base_seq is the stored seq → its sections replace
// the stored ones; anything else → ErrNeedFull. A different digest for an accepted seq is rejected.
func (in *Ingester) Inventory(ctx context.Context, deviceID string, raw []byte) (int64, error) {
	dev, err := db.GetDevice(ctx, in.DB, deviceID)
	if err != nil {
		return 0, err
	}
	keys, err := executorKey(dev)
	if err != nil {
		return 0, err
	}
	var inv payload.Inventory
	o, _, code, err := in.verify(raw, "INVENTORY", keys, &inv)
	if code == refusal.OK && inv.DeviceID != deviceID {
		code, err = refusal.Device, fmt.Errorf("INVENTORY for device %s on %s's connection", inv.DeviceID, deviceID)
	}
	if code != refusal.OK {
		in.auditReject(ctx, deviceID, "inventory.rejected", err)
		return 0, &RejectError{fmt.Errorf("%s: %v", code, err)}
	}
	digest := o.DigestString()
	err = db.Tx(ctx, in.DB, func(tx *sql.Tx) error {
		var seen string
		err := tx.QueryRowContext(ctx, "SELECT digest FROM inventory_seen WHERE device_id = ? AND seq = ?", deviceID, inv.Seq).Scan(&seen)
		switch {
		case err == nil && seen == digest:
			return nil // duplicate
		case err == nil:
			return &RejectError{fmt.Errorf("INVENTORY seq %d already accepted with another digest", inv.Seq)}
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}
		var cur int64
		var stored sql.NullString
		if err := tx.QueryRowContext(ctx, "SELECT seq_inventory FROM devices WHERE device_id = ? FOR UPDATE", deviceID).Scan(&cur); err != nil {
			return err
		}
		sections := inv.Sections
		switch {
		case inv.Kind == "full" && inv.Seq > cur:
		case inv.Kind == "delta" && inv.BaseSeq != nil && *inv.BaseSeq == cur && inv.Seq > cur:
			if err := tx.QueryRowContext(ctx, "SELECT sections FROM inventory_latest WHERE device_id = ?", deviceID).Scan(&stored); err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if !stored.Valid {
				return ErrNeedFull
			}
			var base map[string]any
			dec := json.NewDecoder(strings.NewReader(stored.String))
			dec.UseNumber()
			if err := dec.Decode(&base); err != nil {
				return err
			}
			for k, v := range inv.Sections {
				base[k] = v
			}
			sections = base
		default:
			return ErrNeedFull
		}
		sb, err := json.Marshal(sections)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `REPLACE INTO inventory_latest (device_id, seq, collected_at, boot_id, boot_time, sections,
			received_at, envelope) VALUES (?, ?, ?, ?, ?, ?, NOW(6), ?)`, deviceID, inv.Seq, inv.CollectedAt, inv.Boot.ID, inv.Boot.Time,
			string(sb), raw); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO inventory_seen (device_id, seq, digest) VALUES (?, ?, ?)", deviceID, inv.Seq, digest); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE devices SET seq_inventory = ? WHERE device_id = ?", inv.Seq, deviceID); err != nil {
			return err
		}
		// Patch status (docs/patch-status.md): OS, restart pending and KBs from the merged sections, in this transaction;
		// then the installed software and its history.
		if err := patchstate.Inventory(ctx, tx, deviceID, inv.Seq, inv.CollectedAt, sb); err != nil {
			return err
		}
		return software.Inventory(ctx, tx, deviceID, inv.Seq, inv.CollectedAt, sb)
	})
	if err != nil {
		return 0, err
	}
	return inv.Seq, nil
}
