// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package revocation

import (
	"encoding/json"
	"reflect"
	"testing"

	"mmp/common/internal/vectors"
)

// TestHistoricalImport runs the historical_import set (change list v2.16 N41).
func TestHistoricalImport(t *testing.T) {
	type stored struct {
		Seq           int64   `json:"seq"`
		Digest        string  `json:"digest"`
		PrevDigest    *string `json:"prev_digest"`
		PolicyVersion *int    `json:"policy_version"`
	}
	conv := func(s *stored) *Stored {
		if s == nil {
			return nil
		}
		out := &Stored{Seq: s.Seq, Digest: s.Digest, PrevDigest: str(s.PrevDigest)}
		if s.PolicyVersion != nil {
			out.PolicyVersion = *s.PolicyVersion
		}
		return out
	}
	for _, c := range vectors.Load(t, "historical_import") {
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
			Prev *stored `json:"prev"`
			Next *stored `json:"next"`
			Rev  struct {
				vecEnv
				PrevDigest *string `json:"prev_digest"`
			}
		}
		var ex struct {
			OK     bool            `json:"ok"`
			Reason *string         `json:"reason"`
			At     json.RawMessage `json:"at"`
			Review *bool           `json:"review"`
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
		r := SourceRev{Seq: in.Rev.Seq, Items: in.Rev.Items, Signers: in.Rev.Signers, TrustRoot: in.Rev.TrustRoot,
			Digest: in.Rev.Digest, PrevDigest: str(in.Rev.PrevDigest)}
		res, err := VerifyHistorical(pols, conv(in.Prev), conv(in.Next), r)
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
		if gotOK != ex.OK || gotReason != wantReason || !reflect.DeepEqual(g, w) || (err == nil && (ex.Review == nil || res.Review != *ex.Review)) {
			t.Errorf("%s: got ok=%v %q at %v review %v, want ok=%v %q at %s review %v", c.Name, gotOK, gotReason, g, res.Review, ex.OK, wantReason, ex.At, ex.Review)
		}
	}
}
