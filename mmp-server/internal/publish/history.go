// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package publish

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"

	"mmp/common/draft"
	"mmp/common/envelope"
	"mmp/common/payload"
	"mmp/common/refusal"
	"mmp/common/revocation"
	"mmp/server/internal/audit"
	"mmp/server/internal/db"
	"mmp/server/internal/revstore"
)

// HistoryOutcome is what the historical import did with one envelope.
type HistoryOutcome struct {
	Seq    int64
	Digest string
	Status string // stored, present (already stored, same digest), review (end of history, not accepted), refused
	Reason string
}

// ImportHistory is the historical import (LLD Server 6.1 step 5 "Missing history", HLD R193; mmp-admin
// import-history): the ordinary revocations from mmp-sign export-history, in seq order, on a path separate from live
// imports. Each one missing from the server is accepted only by revocation.VerifyHistorical (its predecessor stored and
// linked, the stored successor linking to it, anchors agreeing, the C2 rule under some policy version between its
// neighbours' records), and is stored with policy_version null and imported_by "history". One with nothing stored
// after it is the end of history and needs the review: acceptTail stores it after the admin confirmed. Declared
// recovery sets as predecessors (HLD R196) come with their import.
func (im *Importer) ImportHistory(ctx context.Context, envs [][]byte, acceptTail bool, actor string) ([]HistoryOutcome, error) {
	type item struct {
		raw []byte
		o   *envelope.Opened
		r   *payload.Revocation
	}
	var items []item
	for i, raw := range envs {
		o, code, err := envelope.Open(raw, im.InstallationID)
		if code != refusal.OK {
			return nil, refusedf(code, "envelope %d: %v", i+1, err)
		}
		var r payload.Revocation
		if o.Env.Type != "REVOCATION" {
			return nil, refusedf(refusal.Envelope, "envelope %d is a %s", i+1, o.Env.Type)
		}
		if code, path, err := o.DecodeChecked(&r); code != refusal.OK {
			return nil, refusedf(code, "envelope %d: %v (%s)", i+1, err, path)
		}
		if r.Checkpoint {
			continue // the journal keeps checkpoint parts too; the historical import is for ordinary revocations
		}
		items = append(items, item{raw, o, &r})
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].r.RevocationSeq < items[j].r.RevocationSeq })
	var out []HistoryOutcome
	for _, it := range items {
		oc := HistoryOutcome{Seq: it.r.RevocationSeq, Digest: it.o.DigestString()}
		err := db.Tx(ctx, im.DB, func(tx *sql.Tx) error {
			var have string
			err := tx.QueryRowContext(ctx, "SELECT digest FROM trust_objects WHERE type = 'REVOCATION' AND version = ?", oc.Seq).Scan(&have)
			switch {
			case err == nil && have == oc.Digest:
				oc.Status = "present"
				return nil
			case err == nil:
				oc.Status, oc.Reason = "refused", "fork: another revocation is stored at this seq ("+have+")"
				return nil
			case !errors.Is(err, sql.ErrNoRows):
				return err
			}
			chain, err := revstore.Chain(ctx, tx, im.InstallationID)
			if err != nil {
				return err
			}
			prev, err := stored(ctx, tx, im.InstallationID, oc.Seq-1)
			if err != nil {
				return err
			}
			next, err := stored(ctx, tx, im.InstallationID, oc.Seq+1)
			if err != nil {
				return err
			}
			var cat []string
			root := false
			for _, p := range chain {
				by := draft.RevocationSigners(it.o, p)
				cat = append(cat, by.Catalog...)
				root = root || by.TrustRoot
			}
			sr := revocation.SourceRev{Seq: oc.Seq, Signers: cat, TrustRoot: root, Digest: oc.Digest}
			for _, x := range it.r.Items {
				sr.Items = append(sr.Items, x.String())
			}
			if it.r.PrevDigest != nil {
				sr.PrevDigest = *it.r.PrevDigest
			}
			res, err := revocation.VerifyHistorical(draft.RevPolicies(chain), prev, next, sr)
			if err != nil {
				oc.Status, oc.Reason = "refused", err.Error()
				return nil
			}
			if res.Review && !acceptTail {
				oc.Status, oc.Reason = "review", "end of history: nothing stored after it; confirm with --accept-tail after checking it"
				return nil
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO trust_objects (digest, type, version, envelope, imported_by, imported_at, policy_version)
				VALUES (?, 'REVOCATION', ?, ?, 'history', NOW(6), NULL)`, oc.Digest, oc.Seq, it.raw); err != nil {
				return err
			}
			for _, x := range it.r.Items {
				if err := addRevoked(ctx, tx, x.Kind, x.Ref, oc.Seq); err != nil {
					return err
				}
			}
			oc.Status = "stored"
			if err := audit.Append(ctx, tx, actor, "import_history", oc.Digest, map[string]any{"type": "REVOCATION", "version": fmt.Sprint(oc.Seq)}); err != nil {
				return err
			}
			return db.Change(ctx, tx, "", "object:REVOCATION")
		})
		if err != nil {
			return out, err
		}
		out = append(out, oc)
	}
	return out, nil
}

// stored is the ordinary revocation at seq as VerifyHistorical sees it (nil if none).
func stored(ctx context.Context, q db.Querier, inst string, seq int64) (*revocation.Stored, error) {
	if seq < 1 {
		return nil, nil
	}
	var env []byte
	var digest string
	var pv sql.NullInt64
	err := q.QueryRowContext(ctx, "SELECT digest, envelope, policy_version FROM trust_objects WHERE type = 'REVOCATION' AND version = ?", seq).Scan(&digest, &env, &pv)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	s := &revocation.Stored{Seq: seq, Digest: digest, PolicyVersion: int(pv.Int64)}
	var r payload.Revocation
	if o, code, _ := envelope.Open(env, inst); code == refusal.OK {
		if c, _ := o.Decode(&r); c == refusal.OK && r.PrevDigest != nil {
			s.PrevDigest = *r.PrevDigest
		}
	}
	return s, nil
}
