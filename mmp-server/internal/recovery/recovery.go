// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package recovery is the restore procedure of LLD Server 11.4 (HLD 4.6, D16, D19, D29, N247), after an operator has
// restored the database from a backup and migrated it:
//
//  1. Start (mmp-admin restore) puts the server in recovery mode: the agent API answers GET /v1/work only with
//     send_held_objects, accepts POST /v1/held-objects and quarantines results; inventory, logs, health and renewal
//     answer 503, enrollment is closed, the workers pause. A device certificate issued after the backup point is
//     accepted when it chains to the device CA and its device exists and isn't blocked (recorded, source recovery).
//  2. Heartbeats report each device's held versions (devices.held, as always).
//  3. Every uploaded envelope is kept in recovery_objects and imported exactly like an import (package publish)
//     in dependency order: POLICY, BASELINE, DEVICE_RECORD, CATALOG, ordinary REVOCATIONs by seq; SETTINGS are kept as
//     the device's latest so the next one continues above it. Checkpoint parts are imported only at finish, after all
//     objects have arrived (HLD R176); one that still fails is kept as evidence and alerted. A CATALOG whose items the
//     restored DB lacks waits until they are re-imported from the mmp-sign archive (mmp-admin import, then
//     mmp-admin recovery reconcile).
//  4. Finish refuses while any device holds a POLICY, BASELINE, CATALOG, REVOCATION or DEVICE_RECORD version the DB
//     lacks, or fewer than 95% of active devices have reported (unless accepted). Then it promotes quarantined
//     results with the full intake checks (HLD R218, R220), moves the remaining non-final jobs to unknown, activates
//     the recovery certificates, and returns to normal mode.
package recovery

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"mmp/common/envelope"
	"mmp/common/payload"
	"mmp/common/policy"
	"mmp/common/refusal"
	"mmp/server/internal/alerts"
	"mmp/server/internal/audit"
	"mmp/server/internal/db"
	"mmp/server/internal/ingest"
	"mmp/server/internal/publish"
)

// Active reports whether the server is in recovery mode.
func Active(ctx context.Context, q db.Querier) bool {
	var a bool
	q.QueryRowContext(ctx, "SELECT active FROM recovery_state WHERE id = 1").Scan(&a)
	return a
}

// Flag caches Active for the request paths (re-read at most every 2 s).
type Flag struct {
	DB   *sql.DB
	mu   sync.Mutex
	at   time.Time
	last bool
}

// On reports recovery mode, cached briefly.
func (f *Flag) On(ctx context.Context) bool {
	if f == nil || f.DB == nil {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if time.Since(f.at) > 2*time.Second {
		f.last, f.at = Active(ctx, f.DB), time.Now()
	}
	return f.last
}

// Start enters recovery mode.
func Start(ctx context.Context, d *sql.DB, by, note string) error {
	return db.Tx(ctx, d, func(tx *sql.Tx) error {
		var active bool
		tx.QueryRowContext(ctx, "SELECT active FROM recovery_state WHERE id = 1 FOR UPDATE").Scan(&active)
		if active {
			return errors.New("recovery: already in recovery mode (mmp-admin recovery status)")
		}
		if _, err := tx.ExecContext(ctx, `REPLACE INTO recovery_state (id, active, started_at, started_by, note) VALUES (1, TRUE, NOW(6), ?, ?)`, by, note); err != nil {
			return err
		}
		for _, t := range []string{"recovery_objects", "recovery_devices"} {
			if _, err := tx.ExecContext(ctx, "DELETE FROM "+t); err != nil {
				return err
			}
		}
		if err := db.Change(ctx, tx, "", "recovery"); err != nil {
			return err
		}
		return audit.Append(ctx, tx, by, "recovery.start", "server", map[string]any{"note": note})
	})
}

// Uploaded reports whether the device has uploaded its held-object set in this recovery.
func Uploaded(ctx context.Context, q db.Querier, deviceID string) bool {
	var n int
	q.QueryRowContext(ctx, "SELECT COUNT(*) FROM recovery_devices WHERE device_id = ?", deviceID).Scan(&n)
	return n > 0
}

// Service handles the uploads and reconciliation.
type Service struct {
	DB             *sql.DB
	InstallationID string
	Importer       *publish.Importer
	Ingest         *ingest.Ingester
}

type head struct {
	typ        string
	version    int64
	part       int64
	checkpoint bool
}

func (s *Service) head(o *envelope.Opened) (head, error) {
	var p map[string]any
	if err := json.Unmarshal(o.PayloadBytes, &p); err != nil {
		return head{}, err
	}
	num := func(k string) int64 { f, _ := p[k].(float64); return int64(f) }
	h := head{typ: o.Env.Type}
	switch o.Env.Type {
	case "POLICY":
		h.version = num("policy_version")
	case "BASELINE":
		h.version = num("baseline_version")
	case "CATALOG":
		h.version = num("generation")
	case "DEVICE_RECORD":
		h.version = num("record_version")
	case "SETTINGS":
		h.version = num("settings_version")
	case "REVOCATION":
		h.version, h.part = num("revocation_seq"), num("part")
		h.checkpoint, _ = p["checkpoint"].(bool)
	default:
		return h, fmt.Errorf("recovery: %s isn't part of a held-object set", o.Env.Type)
	}
	return h, nil
}

// Upload stores a device's held-object page (POST /v1/held-objects) and runs a reconcile pass. It returns the
// digests now kept (D23: the device doesn't resend them). An envelope that doesn't open is refused.
func (s *Service) Upload(ctx context.Context, deviceID string, objects []json.RawMessage) ([]string, error) {
	stored := []string{}
	err := db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
		for _, raw := range objects {
			o, code, err := envelope.Open(raw, s.InstallationID)
			if code != refusal.OK {
				return fmt.Errorf("recovery: envelope: %s %v", code, err)
			}
			h, err := s.head(o)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT IGNORE INTO recovery_objects (digest, type, version, part, checkpoint, device_id, envelope, state,
				received_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', NOW(6), NOW(6))`, o.DigestString(), h.typ, h.version, h.part,
				h.checkpoint, deviceID, []byte(raw)); err != nil {
				return err
			}
			stored = append(stored, o.DigestString())
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO recovery_devices (device_id, uploaded_at, objects) VALUES (?, NOW(6), ?)
			ON DUPLICATE KEY UPDATE uploaded_at = VALUES(uploaded_at), objects = objects + VALUES(objects)`, deviceID, len(objects))
		return err
	})
	if err != nil {
		return nil, err
	}
	if _, err := s.Reconcile(ctx, false); err != nil {
		return stored, err
	}
	return stored, nil
}

var rank = map[string]int{"POLICY": 1, "BASELINE": 2, "DEVICE_RECORD": 3, "CATALOG": 4, "SETTINGS": 5, "REVOCATION": 6}

type obj struct {
	digest, typ, device string
	version, part       int64
	checkpoint          bool
	env                 []byte
}

// Reconcile imports the pending and refused uploads in dependency order, repeating while a pass makes progress;
// checkpoint parts only when checkpoints is true (finish). It returns the number newly stored.
func (s *Service) Reconcile(ctx context.Context, checkpoints bool) (int, error) {
	total := 0
	for pass := 0; pass < 10; pass++ {
		rows, err := s.DB.QueryContext(ctx, `SELECT digest, type, version, part, checkpoint, device_id, envelope FROM recovery_objects
			WHERE state IN ('pending', 'refused')`)
		if err != nil {
			return total, err
		}
		var objs []obj
		for rows.Next() {
			var x obj
			if err := rows.Scan(&x.digest, &x.typ, &x.version, &x.part, &x.checkpoint, &x.device, &x.env); err != nil {
				rows.Close()
				return total, err
			}
			if x.checkpoint && !checkpoints {
				continue
			}
			objs = append(objs, x)
		}
		rows.Close()
		sort.SliceStable(objs, func(i, j int) bool {
			a, b := objs[i], objs[j]
			if rank[a.typ] != rank[b.typ] {
				return rank[a.typ] < rank[b.typ]
			}
			if a.checkpoint != b.checkpoint {
				return !a.checkpoint
			}
			if a.version != b.version {
				return a.version < b.version
			}
			return a.part < b.part
		})
		progress := 0
		for _, x := range objs {
			state, msg := s.importOne(ctx, x)
			if state == "stored" {
				progress++
			}
			if _, err := s.DB.ExecContext(ctx, "UPDATE recovery_objects SET state = ?, error = NULLIF(?, ''), updated_at = NOW(6) WHERE digest = ?",
				state, msg, x.digest); err != nil {
				return total, err
			}
		}
		total += progress
		if progress == 0 {
			break
		}
	}
	return total, nil
}

// importOne imports one uploaded envelope: stored, superseded (the DB holds this version or a newer one) or refused.
func (s *Service) importOne(ctx context.Context, x obj) (string, string) {
	if x.typ == "SETTINGS" {
		return s.settings(ctx, x)
	}
	_, err := s.Importer.Import(ctx, x.env, "device:"+x.device)
	if err == nil {
		return "stored", ""
	}
	var re *publish.RefusedError
	if errors.As(err, &re) && (re.Code == refusal.VersionRollback || strings.Contains(err.Error(), "already")) {
		return "superseded", err.Error()
	}
	return "refused", err.Error()
}

// settings keeps a device's uploaded SETTINGS (signed by a job key of the current POLICY) as its latest when it is
// newer than the DB's, with an empty values hash: the settings role then signs the next version above it (11.4).
func (s *Service) settings(ctx context.Context, x obj) (string, string) {
	o, code, err := envelope.Open(x.env, s.InstallationID)
	if code != refusal.OK {
		return "refused", err.Error()
	}
	pol, err := db.CurrentPolicy(ctx, s.DB)
	if err != nil || pol == nil {
		return "refused", "no POLICY"
	}
	var st payload.Settings
	if code, path, err := o.DecodeChecked(&st); code != refusal.OK {
		return "refused", fmt.Sprintf("%s %v (%s)", code, err, path)
	}
	if len(o.ValidKeys(policy.JobKeysAt(pol, st.IssuedAt))) < 1 {
		return "refused", "not signed by a job key of the current POLICY valid at issued_at"
	}
	if st.DeviceID != x.device {
		return "refused", "SETTINGS of another device"
	}
	var cur sql.NullInt64
	s.DB.QueryRowContext(ctx, "SELECT MAX(settings_version) FROM device_settings WHERE device_id = ?", st.DeviceID).Scan(&cur)
	if cur.Valid && cur.Int64 >= st.SettingsVersion {
		return "superseded", ""
	}
	_, err = s.DB.ExecContext(ctx, `INSERT INTO device_settings (device_id, settings_version, digest, values_hash, envelope, sources, created_at)
		VALUES (?, ?, ?, ?, ?, '{"recovered":"device"}', NOW(6))`, st.DeviceID, st.SettingsVersion, o.DigestString(), strings.Repeat("0", 64), x.env)
	if err != nil {
		return "refused", err.Error()
	}
	return "stored", ""
}

// Status is the recovery view (mmp-admin recovery status).
type Status struct {
	Active         bool              `json:"active"`
	StartedAt      string            `json:"started_at,omitempty"`
	Devices        int               `json:"active_devices"`
	Reported       int               `json:"reported_since_start"`
	Uploaded       int               `json:"uploaded_held_objects"`
	Objects        map[string]int    `json:"objects_by_state"`
	Missing        []string          `json:"missing"` // versions devices hold that the DB lacks
	Refused        []string          `json:"refused,omitempty"`
	Quarantined    int               `json:"quarantined_results"`
	NonFinalJobs   int               `json:"non_final_jobs"`
	RecoveryCerts  int               `json:"recovery_certificates"`
	DBVersions     map[string]int64  `json:"db_versions"`
	DeviceVersions map[string]int64  `json:"device_versions"`
	Records        map[string]string `json:"-"`
}

var nonFinal = []string{"draft", "awaiting_approval", "ready", "delivered", "queued", "cancel_pending"}

func (s *Service) dbMax(ctx context.Context, typ string) int64 {
	var v sql.NullInt64
	s.DB.QueryRowContext(ctx, "SELECT MAX(version) FROM trust_objects WHERE type = ?", typ).Scan(&v)
	if typ == "REVOCATION" {
		var c sql.NullInt64
		s.DB.QueryRowContext(ctx, "SELECT MAX(revocation_seq) FROM revocation_checkpoints").Scan(&c)
		if c.Int64 > v.Int64 {
			return c.Int64
		}
	}
	return v.Int64
}

// GetStatus computes the recovery view.
func (s *Service) GetStatus(ctx context.Context) (*Status, error) {
	st := &Status{Objects: map[string]int{}, DBVersions: map[string]int64{}, DeviceVersions: map[string]int64{}}
	var started sql.NullInt64
	// UNIX_TIMESTAMP of a DATETIME(6) is a decimal; whole seconds as an integer.
	err := s.DB.QueryRowContext(ctx, "SELECT active, CAST(FLOOR(UNIX_TIMESTAMP(started_at)) AS SIGNED) FROM recovery_state WHERE id = 1").Scan(&st.Active, &started)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if started.Valid {
		st.StartedAt = time.Unix(started.Int64, 0).UTC().Format(time.RFC3339)
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT d.device_id, COALESCE(d.hostname_reported, ''), d.record_version, COALESCE(d.held, '{}'),
		COALESCE(d.last_seen_at >= r.started_at, FALSE) FROM devices d LEFT JOIN recovery_state r ON r.id = 1 WHERE d.state = 'active'`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, host, held string
		var rec int64
		var seen bool
		if err := rows.Scan(&id, &host, &rec, &held, &seen); err != nil {
			rows.Close()
			return nil, err
		}
		st.Devices++
		if seen {
			st.Reported++
		}
		var h payload.Held
		json.Unmarshal([]byte(held), &h)
		for k, v := range map[string]int64{"POLICY": h.Policy, "BASELINE": h.Baseline, "CATALOG": h.Catalog, "REVOCATION": h.Revocation} {
			st.DeviceVersions[k] = max(st.DeviceVersions[k], v)
		}
		if h.Record > rec {
			st.Missing = append(st.Missing, fmt.Sprintf("DEVICE_RECORD %d of %s %s (DB %d)", h.Record, host, id, rec))
		}
	}
	rows.Close()
	for _, t := range []string{"POLICY", "BASELINE", "CATALOG", "REVOCATION"} {
		st.DBVersions[t] = s.dbMax(ctx, t)
		if st.DeviceVersions[t] > st.DBVersions[t] {
			st.Missing = append(st.Missing, fmt.Sprintf("%s %d (DB %d)", t, st.DeviceVersions[t], st.DBVersions[t]))
		}
	}
	sort.Strings(st.Missing)
	s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM recovery_devices").Scan(&st.Uploaded)
	or, err := s.DB.QueryContext(ctx, "SELECT state, COUNT(*) FROM recovery_objects GROUP BY state")
	if err != nil {
		return nil, err
	}
	for or.Next() {
		var k string
		var n int
		or.Scan(&k, &n)
		st.Objects[k] = n
	}
	or.Close()
	rr, err := s.DB.QueryContext(ctx, "SELECT type, version, part, COALESCE(error, '') FROM recovery_objects WHERE state IN ('refused', 'evidence') ORDER BY type, version, part")
	if err != nil {
		return nil, err
	}
	for rr.Next() {
		var t, e string
		var v, p int64
		rr.Scan(&t, &v, &p, &e)
		st.Refused = append(st.Refused, fmt.Sprintf("%s %d/%d: %s", t, v, p, e))
	}
	rr.Close()
	s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM results_quarantine WHERE reason = 'recovery'").Scan(&st.Quarantined)
	s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM jobs WHERE state IN ('"+strings.Join(nonFinal, "','")+"')").Scan(&st.NonFinalJobs)
	s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM device_certs WHERE source = 'recovery' AND state = 'pending'").Scan(&st.RecoveryCerts)
	return st, nil
}

// FinishResult is what Finish did.
type FinishResult struct {
	Promoted, StillQuarantined, Unknown, Certificates, Checkpoints int
}

// Finish ends recovery mode (11.4 step 4).
func (s *Service) Finish(ctx context.Context, by string, acceptPartial bool) (*FinishResult, error) {
	if !Active(ctx, s.DB) {
		return nil, errors.New("recovery: not in recovery mode")
	}
	res := &FinishResult{}
	n, err := s.Reconcile(ctx, true)
	if err != nil {
		return nil, err
	}
	res.Checkpoints = n
	// Checkpoint parts that still fail: kept as evidence, not delivered, and the admin is alerted (11.4).
	rows, err := s.DB.QueryContext(ctx, "SELECT digest, version, part, COALESCE(error, '') FROM recovery_objects WHERE checkpoint AND state = 'refused'")
	if err != nil {
		return nil, err
	}
	type ev struct {
		digest, msg   string
		version, part int64
	}
	var evs []ev
	for rows.Next() {
		var x ev
		rows.Scan(&x.digest, &x.version, &x.part, &x.msg)
		evs = append(evs, x)
	}
	rows.Close()
	st, err := s.GetStatus(ctx)
	if err != nil {
		return nil, err
	}
	if len(st.Missing) > 0 {
		return nil, fmt.Errorf("recovery: devices hold versions the DB lacks; re-import them from the mmp-sign archive (mmp-admin import, then mmp-admin recovery reconcile): %s",
			strings.Join(st.Missing, "; "))
	}
	if st.Devices > 0 && st.Reported*100 < st.Devices*95 && !acceptPartial {
		return nil, fmt.Errorf("recovery: %d of %d active devices reported since the restore (95%% needed; --accept-partial after a timeout)", st.Reported, st.Devices)
	}
	// Quarantined results first, so a job whose final RESULT arrived ends in that state; the rest become unknown.
	if res.Promoted, res.StillQuarantined, err = s.Ingest.Promote(ctx); err != nil {
		return nil, err
	}
	err = db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
		for _, x := range evs {
			if _, err := tx.ExecContext(ctx, "UPDATE recovery_objects SET state = 'evidence' WHERE digest = ?", x.digest); err != nil {
				return err
			}
			if _, err := alerts.Raise(ctx, tx, "recovery_checkpoint_refused", "high", "", "checkpoint:"+x.digest,
				map[string]any{"revocation_seq": x.version, "part": x.part, "error": x.msg}); err != nil {
				return err
			}
		}
		r, err := tx.ExecContext(ctx, "UPDATE jobs SET state = 'unknown' WHERE state IN ('"+strings.Join(nonFinal, "','")+"')")
		if err != nil {
			return err
		}
		u, _ := r.RowsAffected()
		res.Unknown = int(u)
		// A certificate accepted in recovery mode becomes the device's active one; its older ones are revoked.
		cr, err := tx.QueryContext(ctx, "SELECT serial, device_id FROM device_certs WHERE source = 'recovery' AND state = 'pending'")
		if err != nil {
			return err
		}
		type cert struct{ serial, device string }
		var cs []cert
		for cr.Next() {
			var c cert
			cr.Scan(&c.serial, &c.device)
			cs = append(cs, c)
		}
		cr.Close()
		for _, c := range cs {
			if _, err := tx.ExecContext(ctx, "UPDATE device_certs SET state = 'revoked', revoked_at = NOW(6) WHERE device_id = ? AND state = 'active' AND serial <> ?", c.device, c.serial); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "UPDATE device_certs SET state = 'active', first_used_at = COALESCE(first_used_at, NOW(6)) WHERE serial = ?", c.serial); err != nil {
				return err
			}
		}
		res.Certificates = len(cs)
		if _, err := tx.ExecContext(ctx, "UPDATE recovery_state SET active = FALSE, finished_at = NOW(6), finished_by = ? WHERE id = 1", by); err != nil {
			return err
		}
		if err := db.Change(ctx, tx, "", "recovery"); err != nil {
			return err
		}
		return audit.Append(ctx, tx, by, "recovery.finish", "server", map[string]any{"promoted": res.Promoted, "still_quarantined": res.StillQuarantined,
			"jobs_unknown": res.Unknown, "certificates": res.Certificates, "checkpoint_evidence": len(evs), "reported": st.Reported, "devices": st.Devices})
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}
