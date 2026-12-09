// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package patchstate keeps the patch status of each device (docs/patch-status.md): what its newest scan reported
// missing, what its inventories carry (OS, build, restart pending, installed KBs) and their history, the option
// "a scan is too old after", and the read functions the GUI shows. Everything is derived from RESULT and INVENTORY
// envelopes the server verified against the device's executor key, inside the intake transaction of the object it
// comes from (Result, Inventory; called by package ingest), or from the stored, verified rows by Backfill.
package patchstate

import (
	"context"
	"database/sql"
	"encoding/json"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// Kinds of scan.
const (
	KindWUA = "wua"
	KindPkg = "pkg"
)

// kindOf maps the built-in actions patchstate reads to the scan kind.
func kindOf(action string) string {
	switch action {
	case "wua.scan", "wua.install":
		return KindWUA
	case "pkg.list_updates", "pkg.upgrade":
		return KindPkg
	}
	return ""
}

// Relevant says whether a built-in action feeds patchstate.
func Relevant(action string) bool { return kindOf(action) != "" }

// ResultIn is one stored RESULT as the intake (or Backfill) sees it. Valid is structured_valid true; Structured is
// the parsed structured member (canon tree: map[string]any, []any, string, int64, bool, nil).
type ResultIn struct {
	DeviceID, JobID, RunID string
	Action                 string // the task's built-in action
	State, RefusalCode     string
	FinishedAt             int64 // 0: not in the RESULT; ReceivedAt is used
	ReceivedAt             time.Time
	Valid                  bool
	Structured             any
}

func (r *ResultIn) at() int64 {
	if r.FinishedAt > 0 {
		return r.FinishedAt
	}
	return r.ReceivedAt.Unix()
}

// Result updates the patch state from one RESULT, in the transaction that stores it (only call it for a RESULT
// that was newly stored). wua.scan / pkg.list_updates: a finished result with valid structured replaces the
// device's scan and list unless an equal-or-newer scan (by finished_at) is stored, and writes the day's row; a
// failed, interrupted or refused run, or a finished one without valid structured, is only noted as the last failure.
// wua.install / pkg.upgrade: a finished result with valid structured marks the list stale (changed_since), and
// wua.install's installed KBs are remembered for device_kbs.installed_job. Other actions and states change nothing.
func Result(ctx context.Context, tx *sql.Tx, r ResultIn) error {
	kind := kindOf(r.Action)
	if kind == "" || r.State == "queued" {
		return nil
	}
	s, _ := r.Structured.(map[string]any)
	ok := r.State == "finished" && r.Valid && s != nil
	switch r.Action {
	case "wua.scan", "pkg.list_updates":
		if ok {
			sc, err := parseScan(r.Action, s)
			if err == nil {
				return applyScan(ctx, tx, r, sc)
			}
		}
		if why := failure(r, s); why != "" {
			return applyFailure(ctx, tx, r, kind, why)
		}
	case "wua.install", "pkg.upgrade":
		if !ok {
			return nil
		}
		if err := applyChange(ctx, tx, r.DeviceID, kind, r.at()); err != nil {
			return err
		}
		if r.Action == "wua.install" {
			return installedKBs(ctx, tx, r, s)
		}
	}
	return nil
}

// failure is the last_failure text of a scan that didn't succeed; "" for states that aren't a failed scan (expired
// and cancelled: the scan never ran).
func failure(r ResultIn, s map[string]any) string {
	switch r.State {
	case "failed":
		if why, _ := s["reason"].(string); why != "" && r.Valid {
			return clip(why, 64)
		}
		return "failed"
	case "interrupted":
		return "interrupted"
	case "refused":
		return clip("refused "+r.RefusalCode, 64)
	case "finished":
		if s == nil {
			return "no structured result"
		}
		return "structured result invalid"
	}
	return ""
}

// ensureScanRow creates the device's device_scan row if needed and locks it, so concurrent intakes for one device
// serialize. It returns the stored scanned_at and last_change_at.
func ensureScanRow(ctx context.Context, tx *sql.Tx, deviceID, kind string) (sql.NullInt64, sql.NullInt64, error) {
	var scanned, change sql.NullInt64
	if _, err := tx.ExecContext(ctx, "INSERT IGNORE INTO device_scan (device_id, kind) VALUES (?, ?)", deviceID, kind); err != nil {
		return scanned, change, err
	}
	err := tx.QueryRowContext(ctx, "SELECT scanned_at, last_change_at FROM device_scan WHERE device_id = ? FOR UPDATE", deviceID).Scan(&scanned, &change)
	return scanned, change, err
}

func applyScan(ctx context.Context, tx *sql.Tx, r ResultIn, sc *scan) error {
	at := r.at()
	scanned, change, err := ensureScanRow(ctx, tx, r.DeviceID, sc.kind)
	if err != nil {
		return err
	}
	// The day's row: the newest scan of that UTC day wins, also when results arrive out of order.
	if _, err := tx.ExecContext(ctx, `INSERT INTO patch_daily (day, device_id, kind, n_critical, n_security, n_other, n_total, exact,
		security_known, scanned_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE
		kind = IF(VALUES(scanned_at) >= scanned_at, VALUES(kind), kind),
		n_critical = IF(VALUES(scanned_at) >= scanned_at, VALUES(n_critical), n_critical),
		n_security = IF(VALUES(scanned_at) >= scanned_at, VALUES(n_security), n_security),
		n_other = IF(VALUES(scanned_at) >= scanned_at, VALUES(n_other), n_other),
		n_total = IF(VALUES(scanned_at) >= scanned_at, VALUES(n_total), n_total),
		exact = IF(VALUES(scanned_at) >= scanned_at, VALUES(exact), exact),
		security_known = IF(VALUES(scanned_at) >= scanned_at, VALUES(security_known), security_known),
		scanned_at = GREATEST(scanned_at, VALUES(scanned_at))`,
		time.Unix(at, 0).UTC().Format(time.DateOnly), r.DeviceID, sc.kind, sc.critical, sc.security, sc.other, sc.total, sc.exact,
		sc.securityKnown, at); err != nil {
		return err
	}
	if scanned.Valid && at < scanned.Int64 {
		return nil // an older scan never replaces the stored one
	}
	changed := sql.NullInt64{}
	if change.Valid && change.Int64 > at {
		changed = change // an install finished after this scan: the list is stale already
	}
	if _, err := tx.ExecContext(ctx, `UPDATE device_scan SET kind = ?, job_id = ?, run_id = ?, scanned_at = ?, received_at = ?, source = ?,
		source_endpoint = ?, truncated = ?, security_known = ?, n_critical = ?, n_security = ?, n_other = ?, n_total = ?, exact = ?,
		changed_since = ? WHERE device_id = ?`, sc.kind, r.JobID, r.RunID, at, r.ReceivedAt.UTC(), sc.source, sc.endpoint, sc.truncated,
		sc.securityKnown, sc.critical, sc.security, sc.other, sc.total, sc.exact, changed, r.DeviceID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM device_missing WHERE device_id = ?", r.DeviceID); err != nil {
		return err
	}
	const cols = 15
	for start := 0; start < len(sc.rows); start += 100 {
		end := min(start+100, len(sc.rows))
		var q strings.Builder
		q.WriteString(`INSERT INTO device_missing (device_id, ord, kind, update_id, kb, title, severity, categories, classification, size,
			reboot, name, from_version, to_version, security) VALUES `)
		args := make([]any, 0, (end-start)*cols)
		for i := start; i < end; i++ {
			m := sc.rows[i]
			if i > start {
				q.WriteString(", ")
			}
			q.WriteString("(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
			args = append(args, r.DeviceID, i, sc.kind, m.updateID, m.kb, m.title, m.severity, m.categories, m.class, m.size, m.reboot,
				m.name, m.from, m.to, m.security)
		}
		if _, err := tx.ExecContext(ctx, q.String(), args...); err != nil {
			return err
		}
	}
	return nil
}

func applyFailure(ctx context.Context, tx *sql.Tx, r ResultIn, kind, why string) error {
	if _, _, err := ensureScanRow(ctx, tx, r.DeviceID, kind); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE device_scan SET last_failed_at = ?, last_failure = ?, last_failed_job = ?
		WHERE device_id = ? AND (last_failed_at IS NULL OR last_failed_at <= ?)`, r.at(), why, r.JobID, r.DeviceID, r.at())
	return err
}

// applyChange records a finished install: last_change_at is the newest, and changed_since is set when it is after
// the stored scan.
func applyChange(ctx context.Context, tx *sql.Tx, deviceID, kind string, at int64) error {
	if _, _, err := ensureScanRow(ctx, tx, deviceID, kind); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE device_scan SET
		changed_since = IF(scanned_at IS NOT NULL AND ? > scanned_at, GREATEST(COALESCE(changed_since, 0), ?), changed_since),
		last_change_at = GREATEST(COALESCE(last_change_at, 0), ?) WHERE device_id = ?`, at, at, at, deviceID)
	return err
}

var reKB = regexp.MustCompile(`^KB[0-9]{6,8}$`)

// installedKBs remembers the KBs a finished wua.install reported installed and links any device_kbs row already
// listing them (the KB may be in an inventory before the result arrives, or after: Inventory links then).
func installedKBs(ctx context.Context, tx *sql.Tx, r ResultIn, s map[string]any) error {
	ups, _ := s["updates"].([]any)
	var kbs []string
	for _, u := range ups {
		m, _ := u.(map[string]any)
		kb, _ := m["kb"].(string)
		if m["result"] != "installed" || !reKB.MatchString(kb) {
			continue
		}
		if _, err := tx.ExecContext(ctx, "INSERT IGNORE INTO kb_installs (device_id, kb, job_id, finished_at) VALUES (?, ?, ?, ?)",
			r.DeviceID, kb, r.JobID, r.at()); err != nil {
			return err
		}
		kbs = append(kbs, kb)
	}
	return linkKBs(ctx, tx, r.DeviceID, kbs)
}

// linkKBs sets device_kbs.installed_job to the newest install of each KB (all of the device's with kbs nil).
func linkKBs(ctx context.Context, tx *sql.Tx, deviceID string, kbs []string) error {
	q := `UPDATE device_kbs k SET installed_job = (SELECT i.job_id FROM kb_installs i WHERE i.device_id = k.device_id AND i.kb = k.kb
		ORDER BY i.finished_at DESC, i.job_id DESC LIMIT 1)
		WHERE k.device_id = ? AND EXISTS (SELECT 1 FROM kb_installs i WHERE i.device_id = k.device_id AND i.kb = k.kb)`
	args := []any{deviceID}
	if kbs != nil {
		if len(kbs) == 0 {
			return nil
		}
		q += " AND k.kb IN (" + marks(len(kbs)) + ")"
		for _, kb := range kbs {
			args = append(args, kb)
		}
	}
	_, err := tx.ExecContext(ctx, q, args...)
	return err
}

// marks is n comma-separated placeholders.
func marks(n int) string {
	return strings.TrimSuffix(strings.Repeat("?, ", n), ", ")
}

// clip cuts s to at most n characters (the column widths; strings from the signed objects are bounded by their
// schemas, inventory sections that are free-form are not).
func clip(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

func nullStr(s string, ok bool) sql.NullString { return sql.NullString{String: s, Valid: ok} }

// jsonOf is v as JSON for a JSON column.
func jsonOf(v any) sql.NullString {
	b, err := json.Marshal(v)
	if err != nil {
		return sql.NullString{}
	}
	return sql.NullString{String: string(b), Valid: true}
}
