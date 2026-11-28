// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package publish

import (
	"context"
	"database/sql"
	"fmt"
	"slices"

	"mmp/common/draft"
	"mmp/common/envelope"
	"mmp/common/payload"
	"mmp/common/policy"
	"mmp/common/refusal"
	"mmp/common/revocation"
	"mmp/server/internal/db"
	"mmp/server/internal/revstore"
)

// checkpoint imports one checkpoint part (LLD Server 6.1 step 5, HLD R163): the C2 checkpoint rule (privileged
// catalog threshold or the trust root) under the current POLICY, stored in revocation_checkpoints, never in
// trust_objects. When the set's last missing part arrives, the whole set is checked: shape (Set.Check), then
// draft.VerifyCheckpointSet with the newest passed set as baseline and the ordinary revocations above it as source
// (coverage and the prefix rule, head digests, anchors). A set that fails is refused (its last part isn't stored)
// and never delivered; one that passes becomes the newest (passed_at).
func (im *Importer) checkpoint(ctx context.Context, tx *sql.Tx, raw []byte, o *envelope.Opened, r *payload.Revocation, pol *payload.Policy, actor string) (*Result, error) {
	if r.Recovery {
		// The part is verified as an executor verifies it (trust root, shape, the head over the signed payload with
		// RecoveryHeadPayload; HLD R187, R190, R191, N246), then refused: importing declared recovery sets needs the
		// checks against the seqs devices reported, which come later (the slice-8 build notes N246).
		d, code := draft.OpenedRevocationDoc(o, r)
		if code != refusal.OK {
			return nil, refusedf(code, "recovery part payload")
		}
		st := revocation.State{Threshold: int(policy.CatalogThreshold(pol, "privileged"))}
		if code := st.Install(d, draft.RevocationSigners(o, pol)); code != refusal.OK && code != refusal.VersionRollback {
			return nil, refusedf(code, "recovery part %s", r.CheckpointSet)
		}
		return nil, refusedf(refusal.Envelope, "declared recovery sets are verified but not imported yet")
	}
	by := draft.RevocationSigners(o, pol)
	st := revocation.State{Threshold: int(policy.CatalogThreshold(pol, "privileged"))}
	d := draft.RevocationDoc(r, o.DigestString())
	if !by.TrustRoot && len(by.Catalog) < st.Needed(d) {
		return nil, refusedf(refusal.SigThreshold, "checkpoint part needs %d catalog signers or the trust root, has %d", st.Needed(d), len(by.Catalog))
	}
	stored, err := revstore.SetParts(ctx, tx, r.CheckpointSet)
	if err != nil {
		return nil, err
	}
	for _, p := range stored {
		if p.Part == int(r.Part) {
			return nil, refusedf(refusal.VersionRollback, "checkpoint set %s part %d is already imported", r.CheckpointSet, r.Part)
		}
		if p.Parts != int(r.Parts) {
			return nil, refusedf(refusal.Schema, "checkpoint set %s has %d parts, this part says %d", r.CheckpointSet, p.Parts, r.Parts)
		}
	}
	base := int64(0)
	if r.CheckpointBase != nil {
		base = *r.CheckpointBase
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO revocation_checkpoints (digest, set_id, part, parts, revocation_seq, checkpoint_base,
		head_digest, recovery, envelope, created_at, imported_by, policy_version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NOW(6), ?, ?)`,
		o.DigestString(), r.CheckpointSet, r.Part, r.Parts, r.RevocationSeq, base, r.HeadDigest, r.Recovery, raw, actor, pol.PolicyVersion); err != nil {
		return nil, err
	}
	res := &Result{"REVOCATION", o.DigestString(), fmt.Sprintf("checkpoint %s part %d of %d", r.CheckpointSet, r.Part, r.Parts)}
	if len(stored)+1 < int(r.Parts) {
		res.Version += " (set incomplete)"
		return res, nil
	}
	parts, err := revstore.SetParts(ctx, tx, r.CheckpointSet)
	if err != nil {
		return nil, err
	}
	set := &revstore.StoredSet{ID: r.CheckpointSet, Parts: parts}
	if err := set.Set().Check(); err != nil {
		return nil, refusedf(refusal.Schema, "%v", err)
	}
	if err := im.verifySet(ctx, tx, set); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE revocation_checkpoints SET passed_at = NOW(6) WHERE set_id = ?", r.CheckpointSet); err != nil {
		return nil, err
	}
	res.Version += " (set complete, checked, newest)"
	return res, db.Change(ctx, tx, "", "object:REVOCATION")
}

// verifySet runs draft.VerifyCheckpointSet for a complete stored set against the newest passed set and the
// ordinary revocations above it, under the stored POLICY chain (no journal: the server has none).
func (im *Importer) verifySet(ctx context.Context, tx *sql.Tx, set *revstore.StoredSet) error {
	chain, err := revstore.Chain(ctx, tx, im.InstallationID)
	if err != nil {
		return err
	}
	src, _, err := revstore.Source(ctx, tx, func(s *revstore.StoredSet) bool { return s.ID != set.ID })
	if err != nil {
		return err
	}
	var pbs [][]byte
	for _, p := range set.Parts {
		o, code, err := envelope.Open(p.Envelope, im.InstallationID)
		if code != refusal.OK {
			return refused(code, err)
		}
		pbs = append(pbs, o.PayloadBytes)
	}
	if _, err := draft.VerifyCheckpointSet(chain, im.InstallationID, src, pbs, revocation.SignContext{}); err != nil {
		if de, ok := err.(*draft.Error); ok {
			return refusedf(de.Code, "%s", de.Msg)
		}
		return err
	}
	return nil
}

// anchor checks a POLICY's checkpoint_anchor (HLD R155, R184): the set it names is imported and passed, with the
// same part digests, last seq and head digest, and every part meets the checkpoint signer rule under the new POLICY
// (the keys that remain; a signature by a removed key never counts). A POLICY that removes a catalog signer or trust
// root key while revocations exist must carry one: the server publishes it only after that set is imported.
func anchor(ctx context.Context, tx *sql.Tx, cur, next *payload.Policy, inst string) error {
	a := next.CheckpointAnchor
	if a == nil {
		if cur == nil || !removesKey(cur, next) {
			return nil
		}
		seq, _, err := revstore.Head(ctx, tx)
		if err != nil || seq == 0 {
			return err
		}
		return refusedf(refusal.Schema, "POLICY %d removes a signer but carries no checkpoint_anchor (mmp-admin export policy builds the round)", next.PolicyVersion)
	}
	parts, err := revstore.SetParts(ctx, tx, a.SetID)
	if err != nil {
		return err
	}
	if len(parts) != len(a.Parts) || len(parts) == 0 {
		return refusedf(refusal.Schema, "checkpoint_anchor names set %s: import its %d part(s) first", a.SetID, len(a.Parts))
	}
	var passed int
	tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM revocation_checkpoints WHERE set_id = ? AND passed_at IS NOT NULL", a.SetID).Scan(&passed)
	if passed != len(parts) {
		return refusedf(refusal.Schema, "checkpoint_anchor names set %s, which is incomplete or failed its checks", a.SetID)
	}
	last := parts[len(parts)-1]
	if last.Seq != a.LastSeq || last.HeadDigest != a.HeadDigest {
		return refusedf(refusal.Schema, "checkpoint_anchor last_seq/head_digest differ from set %s", a.SetID)
	}
	st := revocation.State{Threshold: int(policy.CatalogThreshold(next, "privileged"))}
	for i, p := range parts {
		if p.Digest != a.Parts[i] {
			return refusedf(refusal.Schema, "checkpoint_anchor part %d digest differs from the imported set", i+1)
		}
		o, code, err := envelope.Open(p.Envelope, inst)
		if code != refusal.OK {
			return refused(code, err)
		}
		by := draft.RevocationSigners(o, next)
		if !by.TrustRoot && len(by.Catalog) < st.Needed(revocation.Doc{Checkpoint: true}) {
			return refusedf(refusal.SigThreshold, "anchored set %s part %d isn't signed by the keys that remain in POLICY %d", a.SetID, i+1, next.PolicyVersion)
		}
	}
	return nil
}

func removesKey(cur, next *payload.Policy) bool {
	for _, k := range cur.CatalogSigners {
		if !slices.ContainsFunc(next.CatalogSigners, func(n payload.CatalogSigner) bool { return n.KeyID == k.KeyID && n.Pub == k.Pub }) {
			return true
		}
	}
	for _, k := range cur.Roots.Keys {
		if !slices.ContainsFunc(next.Roots.Keys, func(n payload.RootKey) bool { return n.KeyID == k.KeyID && n.Pub == k.Pub }) {
			return true
		}
	}
	return false
}
