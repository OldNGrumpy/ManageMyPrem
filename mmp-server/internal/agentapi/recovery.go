// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package agentapi

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"mmp/common/ids"
	"mmp/common/proto"
	"mmp/server/internal/audit"
	"mmp/server/internal/ca"
	"mmp/server/internal/db"
	"mmp/server/internal/recovery"
)

// recoveryClosed are the endpoints that answer 503 in recovery mode (Common 10.4, LLD Server 11.4).
var recoveryClosed = map[string]bool{"POST /v1/inventory": true, "POST /v1/logs": true, "POST /v1/health": true, "POST /v1/renew": true}

// recoveryCert accepts, in recovery mode only, a device certificate the restored DB doesn't know: it chains to the
// device CA (checked by TLS), its SAN device ID exists and isn't blocked. It is recorded (source recovery, pending)
// with an audit event and becomes the device's active certificate when recovery ends (11.4).
func (s *Server) recoveryCert(ctx context.Context, id string, c *x509.Certificate) (string, error) {
	var state string
	if err := s.DB.QueryRowContext(ctx, "SELECT state FROM devices WHERE device_id = ?", id).Scan(&state); err != nil || state != "active" {
		return "", fmt.Errorf("agentapi: recovery: device %s unknown or not active: %w", id, errBlocked)
	}
	spki := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	err := db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT IGNORE INTO device_certs (serial, device_id, spki_sha256, state, issued_at, not_after, source)
			VALUES (?, ?, ?, 'pending', ?, ?, 'recovery')`, ca.SerialHex(c), id, ids.FormatDigest(spki[:]), c.NotBefore.UTC(), c.NotAfter.UTC())
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil
		}
		return audit.Append(ctx, tx, "device:"+id, "recovery.certificate", ca.SerialHex(c), map[string]any{"not_after": c.NotAfter.UTC().Format(time.RFC3339)})
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

// recoveryWork is GET /v1/work in recovery mode: only {send_held_objects: true} until the device has uploaded its
// held-object set, then 204 after the wait. Never jobs, objects, cancels or artifacts (Common 10.4).
func (s *Server) recoveryWork(w http.ResponseWriter, r *http.Request, dev string, wq proto.WorkQuery) {
	if !recovery.Uploaded(r.Context(), s.DB, dev) {
		writeJSON(w, http.StatusOK, proto.WorkResponse{Objects: []json.RawMessage{}, Jobs: []proto.WorkJob{}, Cancels: []json.RawMessage{},
			Artifacts: []proto.Artifact{}, SendHeldObjects: true})
		return
	}
	t := time.NewTimer(time.Duration(min(wq.Wait, 30)) * time.Second)
	defer t.Stop()
	select {
	case <-r.Context().Done():
	case <-t.C:
	}
	w.WriteHeader(http.StatusNoContent)
}

// heldObjects is POST /v1/held-objects (Common 10.2, 10.4): accepted only in recovery mode.
func (s *Server) heldObjects(w http.ResponseWriter, r *http.Request) {
	if !s.Recovery.On(r.Context()) || s.RecoverySvc == nil {
		writeErr(w, http.StatusConflict, "E_NOT_RECOVERING", "the server isn't in recovery mode")
		return
	}
	var req proto.HeldObjectsRequest
	if !readBody(w, r, &req) {
		return
	}
	stored, err := s.RecoverySvc.Upload(r.Context(), deviceOf(r), req.Objects)
	if err != nil {
		s.Log.Printf("held-objects: %v", err)
		writeErr(w, http.StatusBadRequest, "E_ENVELOPE", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, proto.HeldObjectsResponse{Stored: stored})
}
