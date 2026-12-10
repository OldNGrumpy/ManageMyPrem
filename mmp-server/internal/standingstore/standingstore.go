// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package standingstore keeps the server's standing approvals (LLD Server 4.3, 7.6): drafts an admin creates (the
// envelope and semantic checks of Common 4.5, the tasks imported and the constraints only narrowing their specs, the
// classes and windows known to the baseline), the signatures approvers add through mmp-approve (package approvals
// merges them), the active ones the job creator, the scheduler and the rollout engine use, and the local revoke that
// stops new jobs at once (devices refuse it after a REVOCATION kind standing_id). Usage is counted from the jobs
// created per device and UTC day of not_before: never lower than the executor's count at start (D13, N278).
package standingstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"mmp/common/canon"
	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/common/refusal"
	"mmp/common/semantic"
	"mmp/common/standing"
	"mmp/server/internal/audit"
	"mmp/server/internal/db"
)

// Store is the standing approval store of one installation.
type Store struct {
	DB             *sql.DB
	InstallationID string
	Now            func() time.Time
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// RefusedError is a draft or use the executor would refuse, with its Common 12 code.
type RefusedError struct {
	Code refusal.Code
	Err  error
}

func (e *RefusedError) Error() string { return fmt.Sprintf("%s: %v", e.Code, e.Err) }

func refused(code refusal.Code, f string, a ...any) error {
	return &RefusedError{code, fmt.Errorf(f, a...)}
}

// ErrNotFound: no such standing approval.
var ErrNotFound = errors.New("standingstore: no such standing approval")

// Row is a stored standing approval.
type Row struct {
	StandingID string                   `json:"standing_id"`
	Digest     string                   `json:"digest"`
	State      string                   `json:"state"` // pending, active, revoked
	SA         payload.StandingApproval `json:"standing_approval"`
	Approvers  []string                 `json:"approvers"` // user IDs whose signature is collected
	CreatedBy  string                   `json:"created_by"`
	Renews     string                   `json:"renews,omitempty"` // the standing approval this one renews (Renew), "" if none
	Envelope   []byte                   `json:"-"`
}

// TaskVersions returns the imported TASK payloads with this task_id, by digest.
func TaskVersions(ctx context.Context, q db.Querier, taskID string) (map[string]*payload.Task, error) {
	rows, err := q.QueryContext(ctx, "SELECT digest, envelope FROM catalog_items WHERE kind = 'TASK' AND item_id = ?", taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*payload.Task{}
	for rows.Next() {
		var d string
		var env []byte
		if err := rows.Scan(&d, &env); err != nil {
			return nil, err
		}
		var t payload.Task
		if err := db.PayloadOf(env, &t); err != nil {
			return nil, err
		}
		out[d] = &t
	}
	return out, rows.Err()
}

// Check is the draft check shared by Create and the mmp-approve request: every task_id is imported, listed digests
// are imported versions of it, the constraints narrow every version they apply to (5.10), the classes are in the
// baseline and the window IDs are windows of those classes. Warnings: classes whose baseline doesn't allow standing
// approvals yet (the executor refuses E_STANDING_DISALLOWED until a BASELINE allows them).
func Check(ctx context.Context, q db.Querier, sa *payload.StandingApproval) ([]string, error) {
	var warnings []string
	for i, t := range sa.Tasks {
		vs, err := TaskVersions(ctx, q, t.TaskID)
		if err != nil {
			return nil, err
		}
		if len(vs) == 0 {
			return nil, refused(refusal.TaskUnknown, "tasks[%d]: no TASK %s imported", i, t.TaskID)
		}
		for _, d := range t.TaskDigests {
			if _, ok := vs[d]; !ok {
				return nil, refused(refusal.TaskUnknown, "tasks[%d]: %s is not an imported version of %s", i, d, t.TaskID)
			}
		}
		for d, tk := range vs {
			if len(t.TaskDigests) > 0 && !slices.Contains(t.TaskDigests, d) {
				continue
			}
			if err := standing.Narrow(t.ParamConstraints, tk.Params); err != nil {
				return nil, refused(refusal.Schema, "tasks[%d] (%s %s): %v", i, t.TaskID, tk.Version, err)
			}
		}
	}
	bl, err := db.CurrentBaseline(ctx, q)
	if err != nil {
		return nil, err
	}
	if bl == nil {
		return nil, refused(refusal.Baseline, "no BASELINE imported")
	}
	for _, c := range sa.DeviceClasses {
		cb, ok := bl.Classes[c]
		if !ok {
			return nil, refused(refusal.Baseline, "class %s isn't in BASELINE %d", c, bl.BaselineVersion)
		}
		if !cb.AllowStandingApprovals {
			warnings = append(warnings, fmt.Sprintf("BASELINE %d doesn't allow standing approvals for class %s yet", bl.BaselineVersion, c))
		}
	}
	for _, w := range sa.WindowIDs {
		found := false
		for _, cb := range bl.Classes {
			for _, x := range cb.MaintenanceWindows {
				found = found || x.ID == w
			}
		}
		if !found {
			return nil, refused(refusal.Baseline, "window %s isn't a maintenance window of BASELINE %d", w, bl.BaselineVersion)
		}
	}
	return warnings, nil
}

// Create stores a draft (state pending, unsigned). A missing standing_id gets a new UUIDv7, a missing valid_from now.
func (s *Store) Create(ctx context.Context, sa payload.StandingApproval, by string) (*Row, []string, error) {
	return s.create(ctx, sa, by, "")
}

// create is Create; renews, when set, is the approval the draft renews: the link is stored and the audit row is
// standing.renew instead of standing.create. The old approval's row is locked while the draft is inserted, so two
// renewals of it can't both be made.
func (s *Store) create(ctx context.Context, sa payload.StandingApproval, by, renews string) (*Row, []string, error) {
	if sa.StandingID == "" {
		sa.StandingID = ids.NewUUIDv7()
	}
	if sa.ValidFrom == 0 {
		sa.ValidFrom = s.now().Unix()
	}
	env, err := envelope.New("STANDING_APPROVAL", 1, s.InstallationID, sa)
	if err != nil {
		return nil, nil, err
	}
	raw, err := env.JSON()
	if err != nil {
		return nil, nil, err
	}
	o, code, err := envelope.Open(raw, s.InstallationID)
	if code != refusal.OK {
		return nil, nil, &RefusedError{code, err}
	}
	if code, path, err := o.DecodeChecked(new(payload.StandingApproval)); code != refusal.OK {
		return nil, nil, refused(code, "%v (%s)", err, path)
	}
	pv, _ := canon.Parse(o.PayloadBytes)
	if code, path := semantic.Check("STANDING_APPROVAL", pv); code != refusal.OK {
		return nil, nil, refused(code, "semantic check at %s", path)
	}
	warnings, err := Check(ctx, s.DB, &sa)
	if err != nil {
		return nil, nil, err
	}
	row := &Row{StandingID: sa.StandingID, Digest: o.DigestString(), State: "pending", SA: sa, Approvers: []string{}, CreatedBy: by, Renews: renews, Envelope: raw}
	err = db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
		if renews != "" {
			var st string
			if err := tx.QueryRowContext(ctx, "SELECT state FROM standing_approvals WHERE standing_id = ? FOR UPDATE", renews).Scan(&st); errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			} else if err != nil {
				return err
			}
			if st == "revoked" {
				return fmt.Errorf("%w: %s is revoked", ErrNotRenewable, renews)
			}
			var other string
			err := tx.QueryRowContext(ctx, "SELECT standing_id FROM standing_approvals WHERE renews = ? AND state <> 'revoked' LIMIT 1", renews).Scan(&other)
			if err == nil {
				return &RenewalExistsError{Old: renews, Existing: other}
			} else if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO standing_approvals (standing_id, digest, envelope, state, valid_from, valid_until, purpose,
			approvers, created_by, renews, created_at) VALUES (?, ?, ?, 'pending', ?, ?, ?, '[]', ?, ?, NOW(6))`,
			sa.StandingID, row.Digest, raw, sa.ValidFrom, sa.ValidUntil, sa.Purpose, by, sql.NullString{String: renews, Valid: renews != ""}); err != nil {
			return err
		}
		data := map[string]any{"digest": row.Digest, "purpose": sa.Purpose, "valid_from": sa.ValidFrom, "valid_until": sa.ValidUntil, "warnings": warnings}
		if renews != "" {
			data["renews"] = renews
			return audit.Append(ctx, tx, by, "standing.renew", sa.StandingID, data)
		}
		return audit.Append(ctx, tx, by, "standing.create", sa.StandingID, data)
	})
	if err != nil {
		return nil, nil, err
	}
	return row, warnings, nil
}

func scanRow(sc interface{ Scan(...any) error }) (*Row, error) {
	r := &Row{}
	var appr []byte
	if err := sc.Scan(&r.StandingID, &r.Digest, &r.Envelope, &r.State, &appr, &r.CreatedBy, &r.Renews); err != nil {
		return nil, err
	}
	json.Unmarshal(appr, &r.Approvers)
	if err := db.PayloadOf(r.Envelope, &r.SA); err != nil {
		return nil, err
	}
	return r, nil
}

const cols = "standing_id, digest, envelope, state, approvers, created_by, COALESCE(renews, '')"

// Get returns one standing approval (q may be a transaction; FOR UPDATE is the caller's).
func Get(ctx context.Context, q db.Querier, id string) (*Row, error) {
	r, err := scanRow(q.QueryRowContext(ctx, "SELECT "+cols+" FROM standing_approvals WHERE standing_id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return r, err
}

// List returns the standing approvals, newest first.
func (s *Store) List(ctx context.Context) ([]*Row, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT "+cols+" FROM standing_approvals ORDER BY created_at DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Row{}
	for rows.Next() {
		r, err := scanRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Revoke marks a standing approval revoked on the server: no new jobs (7.6). Devices keep accepting it until a
// REVOCATION kind standing_id (mmp-admin export revocation --item standing_id:ID, signed with mmp-sign) reaches them.
func (s *Store) Revoke(ctx context.Context, id, by string) error {
	return db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "UPDATE standing_approvals SET state = 'revoked', revoked_by = ?, revoked_at = NOW(6) WHERE standing_id = ? AND state <> 'revoked'", by, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return audit.Append(ctx, tx, by, "standing.revoke", id, map[string]any{})
	})
}

// Active returns an active, unrevoked standing approval (also not revoked by a REVOCATION the server imported).
func Active(ctx context.Context, q db.Querier, id string) (*Row, error) {
	r, err := Get(ctx, q, id)
	if err != nil {
		return nil, err
	}
	var n int
	q.QueryRowContext(ctx, "SELECT COUNT(*) FROM revoked WHERE kind = 'standing_id' AND ref = ?", id).Scan(&n)
	switch {
	case n > 0 || r.State == "revoked":
		return nil, refused(refusal.StandingExpired, "standing approval %s is revoked", id)
	case r.State != "active":
		return nil, refused(refusal.StandingNoMatch, "standing approval %s is %s (it needs its approvers' signatures: mmp-approve)", id, r.State)
	}
	return r, nil
}

// Used counts the jobs created under the standing approval for the device on the UTC day of t (7.6).
func Used(ctx context.Context, q db.Querier, id, deviceID string, t int64) (int64, error) {
	day := time.Unix(t, 0).UTC().Truncate(24 * time.Hour).Unix()
	var n int64
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM jobs WHERE standing_id = ? AND device_id = ? AND not_before >= ? AND not_before < ?
		AND state NOT IN ('cancelled', 'rejected')`, id, deviceID, day, day+86400).Scan(&n)
	return n, err
}
