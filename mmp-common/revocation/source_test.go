// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package revocation

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"

	"mmp/common/internal/vectors"
)

// TestCheckpointSource runs the checkpoint_source set (change lists v2.12 N24, N28; v2.13 N29, N31–N33): VerifySource
// as mmp-sign uses it.
func TestCheckpointSource(t *testing.T) {
	for _, c := range vectors.Load(t, "checkpoint_source") {
		var in struct {
			Policies []struct {
				Version         int      `json:"version"`
				CatalogSigners  []string `json:"catalog_signers"`
				Threshold       int      `json:"threshold"`
				TrustRootSigned bool     `json:"trust_root_signed"`
				Anchor          *struct {
					SetID      string   `json:"set_id"`
					Parts      []string `json:"parts"`
					LastSeq    int64    `json:"last_seq"`
					HeadDigest string   `json:"head_digest"`
				} `json:"checkpoint_anchor"`
			}
			Baseline *struct {
				PolicyVersion int `json:"policy_version"`
				Set           struct {
					ID    string `json:"id"`
					Parts []vecEnv
				}
			}
			Source []struct {
				vecEnv
				PolicyVersion int     `json:"policy_version"`
				PrevDigest    *string `json:"prev_digest"`
			}
			Draft struct {
				ID       string `json:"id"`
				Parts    []vecEnv
				Recovery bool `json:"recovery"`
			}
			Journal []struct {
				Kind   string `json:"kind"`
				Ref    string `json:"ref"`
				Digest string `json:"digest"`
				Prev   string `json:"prev"`
				Hash   string `json:"hash"`
			}
			Me               string `json:"me"`
			JournalStart     int64  `json:"journal_start"`
			Keystore         *KeystoreHead
			RestoreConfirmed bool  `json:"restore_confirmed"`
			MaxReportedSeq   int64 `json:"max_reported_seq"`
		}
		var ex struct {
			OK       bool            `json:"ok"`
			Reason   *string         `json:"reason"`
			At       json.RawMessage `json:"at"`
			Tail     []int64         `json:"tail"`
			Declared []string        `json:"declared"`
			Gaps     []int64         `json:"gaps"`
		}
		vectors.Must(t, c.Input, &in)
		vectors.Must(t, c.Expect, &ex)

		var pols []Policy
		for _, p := range in.Policies {
			pol := Policy{Version: p.Version, CatalogSigners: p.CatalogSigners, Threshold: p.Threshold, TrustRootSigned: p.TrustRootSigned}
			if p.Anchor != nil {
				pol.Anchor = &Anchor{p.Anchor.SetID, p.Anchor.Parts, p.Anchor.LastSeq, p.Anchor.HeadDigest}
			}
			pols = append(pols, pol)
		}
		var base *Baseline
		if in.Baseline != nil {
			base = &Baseline{PolicyVersion: in.Baseline.PolicyVersion, ID: in.Baseline.Set.ID}
			for _, p := range in.Baseline.Set.Parts {
				base.Parts = append(base.Parts, SignedPart{Part{p.Part, p.Parts, p.CheckpointBase, p.Seq}, p.Items, p.Signers, p.TrustRoot, p.HeadDigest, p.Digest, p.Recovery, bytesOf(p.Payload)})
			}
		}
		var src []SourceRev
		for _, r := range in.Source {
			src = append(src, SourceRev{r.Seq, r.Items, r.Signers, r.TrustRoot, r.PolicyVersion, r.Digest, str(r.PrevDigest)})
		}
		draft := &Draft{Set: Set{ID: in.Draft.ID}, Recovery: in.Draft.Recovery}
		for _, p := range in.Draft.Parts {
			draft.Parts = append(draft.Parts, Part{p.Part, p.Parts, p.CheckpointBase, p.Seq})
			draft.Items = append(draft.Items, p.Items)
			draft.Heads = append(draft.Heads, p.HeadDigest)
			draft.Payloads = append(draft.Payloads, bytesOf(p.Payload))
		}
		ctx := SignContext{Me: in.Me, JournalStart: in.JournalStart, Keystore: in.Keystore,
			RestoreConfirmed: in.RestoreConfirmed, MaxReportedSeq: in.MaxReportedSeq}
		for _, j := range in.Journal {
			ctx.Journal = append(ctx.Journal, JournalEntry{j.Kind, j.Ref, j.Digest, j.Prev, j.Hash})
		}

		res, err := VerifySource(pols, base, src, draft, ctx)
		// N157: the journal also records POLICY, BASELINE, TASK, CATALOG and confirmations; VerifySource reads only
		// revocation and checkpoint entries, so the same history with such entries appended gives the same answer.
		if ctx.Keystore == nil {
			more := ctx
			more.Journal = WithOtherKinds(ctx.Journal)
			res2, err2 := VerifySource(pols, base, src, draft, more)
			if fmt.Sprint(err) != fmt.Sprint(err2) || !reflect.DeepEqual(res, res2) {
				t.Errorf("%s: other journal kinds change the outcome: %v / %v", c.Name, err, err2)
			}
		}
		gotOK, gotReason, gotAt := err == nil, "", any(nil)
		if err != nil {
			se := err.(*SourceError)
			gotReason, gotAt = se.Reason, se.At
		}
		b, _ := json.Marshal(gotAt)
		var g, w any
		_ = json.Unmarshal(b, &g)
		_ = json.Unmarshal(ex.At, &w)
		wantReason := ""
		if ex.Reason != nil {
			wantReason = *ex.Reason
		}
		if err == nil {
			if ex.Tail == nil {
				ex.Tail = []int64{}
			}
			if !reflect.DeepEqual(res.Tail, ex.Tail) || !reflect.DeepEqual(res.Declared, ex.Declared) || !reflect.DeepEqual(res.Gaps, ex.Gaps) {
				t.Errorf("%s: got tail %v declared %v gaps %v, want %v %v %v", c.Name, res.Tail, res.Declared, res.Gaps, ex.Tail, ex.Declared, ex.Gaps)
			}
		}
		if gotOK != ex.OK || gotReason != wantReason || !reflect.DeepEqual(g, w) {
			t.Errorf("%s: got ok=%v %q at %v, want ok=%v %q at %s", c.Name, gotOK, gotReason, g, ex.OK, wantReason, ex.At)
		}
	}
}
