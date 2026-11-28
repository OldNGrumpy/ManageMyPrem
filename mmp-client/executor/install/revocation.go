// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package install

import (
	"database/sql"
	"fmt"

	"mmp/client/executor/store"
	"mmp/common/draft"
	"mmp/common/envelope"
	"mmp/common/payload"
	"mmp/common/policy"
	"mmp/common/refusal"
	"mmp/common/revocation"
)

// revocation installs an ordinary REVOCATION or one checkpoint part (LLD Client 5.2, Common 5.7) with
// revocation.State.Install: the C2 signer rule under the held POLICY (one catalog signer for task_digest /
// config_digest items outside a checkpoint, else the privileged threshold, or the trust root; a recovery part the
// trust root only), seq = held + 1 and prev_digest = head for an ordinary one, base <= held < seq for a part, and a
// recovery part's head over its signed payload. On success the envelope is kept, its items join revoked_items,
// held seq and head move, W_REVOCATION_FORK clears, and queued jobs that are now revoked are refused (OnRevoked).
func (in *Installer) revocation(tx *sql.Tx, raw []byte, o *envelope.Opened) error {
	pol, err := held(tx)
	if err != nil {
		return err
	}
	var r payload.Revocation
	if code, path, err := o.DecodeChecked(&r); code != refusal.OK {
		return refusef(code, "%v (%s)", err, path)
	}
	d, code := draft.OpenedRevocationDoc(o, &r)
	if code != refusal.OK {
		return refusef(code, "recovery head of revocation_seq %d", r.RevocationSeq)
	}
	seq, err := store.MetaInt(tx, "revocation_seq")
	if err != nil {
		return err
	}
	head, err := store.Meta(tx, "revocation_head")
	if err != nil {
		return err
	}
	st := revocation.State{Held: seq, Head: head, Threshold: int(policy.CatalogThreshold(pol, "privileged"))}
	if code := st.Install(d, draft.RevocationSigners(o, pol)); code != refusal.OK {
		return refusef(code, "revocation_seq %d (held %d, prev_digest %q, head %q, checkpoint %v)", r.RevocationSeq, seq, d.PrevDigest, head, r.Checkpoint)
	}
	var set any
	var part any
	if r.Checkpoint {
		set, part = r.CheckpointSet, r.Part
	}
	if _, err := tx.Exec(`INSERT INTO revocation_envelopes (digest, revocation_seq, checkpoint_set, part, envelope, installed_at)
		VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (digest) DO NOTHING`, o.DigestString(), r.RevocationSeq, set, part, raw, in.Now()); err != nil {
		return err
	}
	for _, it := range r.Items {
		if _, err := tx.Exec(`INSERT INTO revoked_items (kind, ref, first_seq) VALUES (?, ?, ?) ON CONFLICT (kind, ref) DO NOTHING`,
			it.Kind, it.Ref, r.RevocationSeq); err != nil {
			return err
		}
	}
	if err := store.SetMeta(tx, "revocation_seq", fmt.Sprint(st.Held)); err != nil {
		return err
	}
	if err := store.SetMeta(tx, "revocation_head", st.Head); err != nil {
		return err
	}
	if err := store.SetWarning(tx, "W_REVOCATION_FORK", false); err != nil {
		return err
	}
	if in.OnRevoked != nil {
		return in.OnRevoked(tx)
	}
	return nil
}
