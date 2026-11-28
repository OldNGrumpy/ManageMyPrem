// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package approvals

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"

	"mmp/common/approval"
	"mmp/common/envelope"
	"mmp/common/refusal"
	"mmp/common/standing"
	"mmp/server/internal/audit"
	"mmp/server/internal/db"
	"mmp/server/internal/standingstore"
)

// standingBundle is the request bundle of a pending standing approval: the envelope with the signatures so far, the
// newest BASELINE and CATALOG, and every imported version of the tasks it covers (mmp-approve checks the narrowing
// against each).
func (s *Service) standingBundle(ctx context.Context, b *approval.Bundle, sr *standingstore.Row) (*approval.Bundle, error) {
	b.Kind, b.Standing, b.RequestedBy = approval.KindStanding, sr.Envelope, sr.CreatedBy
	for _, t := range sr.SA.Tasks {
		env, err := s.envelopes(ctx, "SELECT envelope FROM catalog_items WHERE kind = 'TASK' AND item_id = ? ORDER BY digest", t.TaskID)
		if err != nil {
			return nil, err
		}
		b.Tasks = append(b.Tasks, env...)
	}
	if _, env, err := db.Latest(ctx, s.DB, "BASELINE"); err != nil {
		return nil, err
	} else if env != nil {
		b.Baseline = env
	}
	if _, env, err := db.Latest(ctx, s.DB, "CATALOG"); err != nil {
		return nil, err
	} else if env != nil {
		b.Catalog = env
	}
	return b, nil
}

// standing takes one approver's signature on a pending standing approval (LLD Server 7.6): it must be over the
// stored payload, by the signed-in approver, valid under the current POLICY (the standing role, origin, UP/UV,
// device-bound rule), and by an approver who hasn't signed yet. Its entries are merged into the stored envelope; at
// the threshold (1 approver, 2 distinct in hardened mode) the standing approval becomes active.
func (s *Service) standing(ctx context.Context, raw []byte, o *envelope.Opened, userID string) (*Result, error) {
	pol, err := db.CurrentPolicy(ctx, s.DB)
	if err != nil || pol == nil {
		return nil, refused(refusal.SigThreshold, "no POLICY")
	}
	var sa struct {
		StandingID string `json:"standing_id"`
	}
	if err := json.Unmarshal(o.PayloadBytes, &sa); err != nil {
		return nil, refused(refusal.Schema, "%v", err)
	}
	now := s.now()
	var res *Result
	err = db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
		sr, err := standingstore.Get(ctx, tx, sa.StandingID)
		if errors.Is(err, standingstore.ErrNotFound) {
			return refused(refusal.StandingNoMatch, "no standing approval %s", sa.StandingID)
		}
		if err != nil {
			return err
		}
		tx.QueryRowContext(ctx, "SELECT 1 FROM standing_approvals WHERE standing_id = ? FOR UPDATE", sa.StandingID).Scan(new(int))
		if sr.State != "pending" {
			return refused(refusal.StandingNoMatch, "standing approval %s is %s, not waiting for signatures", sa.StandingID, sr.State)
		}
		if o.DigestString() != sr.Digest {
			return refused(refusal.ApprovalInvalid, "the signed payload isn't the stored standing approval (digest %s, stored %s)", o.DigestString(), sr.Digest)
		}
		in, code, err := standing.Check(raw, s.InstallationID, pol, nil)
		if code != refusal.OK {
			return &RefusedError{code, err}
		}
		var mine []envelope.Sig
		for i, e := range in.Entries {
			if e.Code == refusal.OK && e.Result.UserID == userID {
				mine = append(mine, o.Env.Sigs[i])
				if err := s.counter(ctx, tx, e.Result.KeyID, e.Result.SignCount, userID, now); err != nil {
					return err
				}
			}
		}
		if len(mine) == 0 {
			code := refusal.ApprovalInvalid
			for _, e := range in.Entries {
				if e.Code != refusal.OK {
					code = e.Code
				}
			}
			return refused(code, "no valid standing-role signature by the signed-in approver")
		}
		if slices.Contains(sr.Approvers, userID) {
			return refused(refusal.SameApprover, "you already signed standing approval %s", sa.StandingID)
		}
		var env envelope.Envelope
		if err := json.Unmarshal(sr.Envelope, &env); err != nil {
			return err
		}
		for _, m := range mine {
			if !slices.ContainsFunc(env.Sigs, func(x envelope.Sig) bool { return x.KeyID == m.KeyID }) {
				env.Sigs = append(env.Sigs, m)
			}
		}
		merged, err := env.JSON()
		if err != nil {
			return err
		}
		all, code, err := standing.Check(merged, s.InstallationID, pol, nil)
		if code != refusal.OK {
			return &RefusedError{code, err}
		}
		state := "pending"
		complete := len(all.Users) >= standing.Threshold(pol)
		if complete {
			state = "active"
		}
		users, _ := json.Marshal(all.Users)
		if _, err := tx.ExecContext(ctx, `UPDATE standing_approvals SET envelope = ?, approvers = ?, state = ?,
			activated_at = IF(? = 'active', NOW(6), NULL) WHERE standing_id = ?`, merged, string(users), state, state, sa.StandingID); err != nil {
			return err
		}
		if err := audit.Append(ctx, tx, "user:"+userID, "standing.sign", sa.StandingID, map[string]any{"digest": sr.Digest,
			"approvers": all.Users, "state": state}); err != nil {
			return err
		}
		res = &Result{Type: "STANDING_APPROVAL", Digest: sr.Digest, Complete: complete}
		if !complete {
			res.Incomplete = "waiting for another approver (hardened mode: 2 distinct)"
		}
		return nil
	})
	return res, err
}
