// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package draft

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"

	"mmp/common/canon"
	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/common/policy"
	"mmp/common/refusal"
	"mmp/common/revocation"
)

// Recorded is a stored REVOCATION envelope (ordinary revocation or checkpoint part) with the policy_version the
// server recorded at its import (LLD Server 4.1, HLD R178); 0 = none (recovered from devices or historical import).
type Recorded struct {
	Envelope      json.RawMessage `json:"envelope"`
	PolicyVersion int64           `json:"policy_version"`
}

// CheckpointSource is what a checkpoint set is judged by (LLD Server 6.1 step 5, HLD R178, R184, R189): the
// baseline set (the newest earlier anchored set, parts in order) and every ordinary revocation above its last seq.
// It travels in a checkpoint draft's context and is what the server's import reads from its tables.
type CheckpointSource struct {
	Baseline []Recorded `json:"baseline"`
	Source   []Recorded `json:"source"`
}

// RevPolicies is the POLICY chain in the form revocation.VerifySource takes: catalog signers, the privileged
// threshold, the anchor. Every entry was verified from the trust root (TrustRootSigned).
func RevPolicies(chain []*payload.Policy) []revocation.Policy {
	var out []revocation.Policy
	for _, p := range chain {
		rp := revocation.Policy{Version: int(p.PolicyVersion), Threshold: int(policy.CatalogThreshold(p, "privileged")), TrustRootSigned: true}
		for _, k := range p.CatalogSigners {
			rp.CatalogSigners = append(rp.CatalogSigners, k.KeyID)
		}
		if a := p.CheckpointAnchor; a != nil {
			rp.Anchor = &revocation.Anchor{SetID: a.SetID, Parts: a.Parts, LastSeq: a.LastSeq, HeadDigest: a.HeadDigest}
		}
		out = append(out, rp)
	}
	return out
}

// signers is who signed o, judged against every POLICY of the chain: the catalog keys any version listed with a
// valid signature (VerifySource checks them against the right version), and the trust root when some version's root
// threshold is met.
func signers(o *envelope.Opened, chain []*payload.Policy) ([]string, bool) {
	cat := map[string]envelope.Key{}
	root := false
	for _, p := range chain {
		for id, k := range policy.CatalogKeys(p) {
			cat[id] = k
		}
		root = root || int64(len(o.ValidKeys(policy.RootKeys(p)))) >= p.Roots.Threshold
	}
	return o.ValidKeys(cat), root
}

func openRev(raw []byte, inst string) (*envelope.Opened, *payload.Revocation, error) {
	o, code, err := envelope.Open(raw, inst)
	if code != refusal.OK {
		return nil, nil, fail(code, "%v", err)
	}
	if o.Env.Type != "REVOCATION" {
		return nil, nil, fail(refusal.Envelope, "a %s, not a REVOCATION", o.Env.Type)
	}
	var r payload.Revocation
	if code, path, err := o.DecodeChecked(&r); code != refusal.OK {
		return nil, nil, fail(code, "%v (%s)", err, path)
	}
	return o, &r, nil
}

func items(r *payload.Revocation) []string {
	out := []string{}
	for _, it := range r.Items {
		out = append(out, it.String())
	}
	return out
}

// PartDigest is the object digest of a REVOCATION payload (Common 4.2): known before anyone signs, so a POLICY's
// checkpoint_anchor can name the parts of the set signed in the same round (HLD R184).
func PartDigest(inst string, ver int64, pb []byte) string {
	d := sha256.Sum256(envelope.ObjectBytes("REVOCATION", ver, inst, pb))
	return ids.FormatDigest(d[:])
}

// VerifyCheckpointSet runs revocation.VerifySource for the set whose parts' payloads are parts (JCS, in order):
// the baseline under its recorded policy and anchored, the source contiguous and linked, coverage (the prefix rule),
// head digests and the latest anchor, and with sc the signer's journal. mmp-sign and the server's import both call
// it; the server passes an empty SignContext.
func VerifyCheckpointSet(chain []*payload.Policy, inst string, src CheckpointSource, parts [][]byte, sc revocation.SignContext) (revocation.Result, error) {
	if len(chain) == 0 {
		return revocation.Result{}, fail(refusal.SigThreshold, "no POLICY chain")
	}
	var base *revocation.Baseline
	for i, rec := range src.Baseline {
		o, r, err := openRev(rec.Envelope, inst)
		if err != nil {
			return revocation.Result{}, fmt.Errorf("baseline part %d: %w", i+1, err)
		}
		if !r.Checkpoint {
			return revocation.Result{}, fail(refusal.Envelope, "baseline part %d is not a checkpoint part", i+1)
		}
		if base == nil {
			base = &revocation.Baseline{PolicyVersion: int(rec.PolicyVersion), ID: r.CheckpointSet}
		}
		cs, root := signers(o, chain)
		var b int64
		if r.CheckpointBase != nil {
			b = *r.CheckpointBase
		}
		base.Parts = append(base.Parts, revocation.SignedPart{Part: revocation.Part{Part: int(r.Part), Parts: int(r.Parts), Base: b, Seq: r.RevocationSeq},
			Items: items(r), Signers: cs, TrustRoot: root, HeadDigest: r.HeadDigest, Digest: o.DigestString(), Recovery: r.Recovery,
			Payload: o.PayloadBytes})
	}
	var source []revocation.SourceRev
	for i, rec := range src.Source {
		o, r, err := openRev(rec.Envelope, inst)
		if err != nil {
			return revocation.Result{}, fmt.Errorf("source revocation %d: %w", i+1, err)
		}
		if r.Checkpoint {
			return revocation.Result{}, fail(refusal.Envelope, "source revocation %d is a checkpoint part", i+1)
		}
		cs, root := signers(o, chain)
		sr := revocation.SourceRev{Seq: r.RevocationSeq, Items: items(r), Signers: cs, TrustRoot: root,
			PolicyVersion: int(rec.PolicyVersion), Digest: o.DigestString()}
		if r.PrevDigest != nil {
			sr.PrevDigest = *r.PrevDigest
		}
		source = append(source, sr)
	}
	d := &revocation.Draft{}
	for i, pb := range parts {
		var r payload.Revocation
		if err := canon.Decode(pb, &r); err != nil || !r.Checkpoint {
			return revocation.Result{}, fail(refusal.Schema, "set part %d is not a checkpoint part", i+1)
		}
		if i == 0 {
			d.ID, d.Recovery = r.CheckpointSet, r.Recovery
		} else if r.CheckpointSet != d.ID {
			return revocation.Result{}, fail(refusal.Schema, "set part %d belongs to set %s", i+1, r.CheckpointSet)
		}
		var b int64
		if r.CheckpointBase != nil {
			b = *r.CheckpointBase
		}
		d.Parts = append(d.Parts, revocation.Part{Part: int(r.Part), Parts: int(r.Parts), Base: b, Seq: r.RevocationSeq})
		d.Items = append(d.Items, items(&r))
		d.Heads = append(d.Heads, r.HeadDigest)
		d.Payloads = append(d.Payloads, pb)
	}
	res, err := revocation.VerifySource(RevPolicies(chain), base, source, d, sc)
	if err != nil {
		code := refusal.Schema
		if se, ok := err.(*revocation.SourceError); ok {
			switch se.Reason {
			case "gap":
				code = refusal.RevocationGap
			case "fork", "anchor_mismatch":
				code = refusal.RevocationFork
			}
		}
		return res, fail(code, "checkpoint set %s: %v", d.ID, err)
	}
	return res, nil
}
