// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package revocation

import (
	"testing"

	"mmp/common/canon"
	"mmp/common/internal/vectors"
	"mmp/common/payload"
	"mmp/common/refusal"
)

// TestRecoveryAgreement runs the recovery_agreement set (N246): one signed recovery part through State.Install (the
// executor's and the server import's check) and through VerifySource (mmp-sign's), both from the payload bytes.
func TestRecoveryAgreement(t *testing.T) {
	for _, c := range vectors.Load(t, "recovery_agreement") {
		var in struct {
			Payload string `json:"payload"`
		}
		var ex struct {
			Result string `json:"result"`
		}
		vectors.Must(t, c.Input, &in)
		vectors.Must(t, c.Expect, &ex)
		var r payload.Revocation
		if err := canon.Decode([]byte(in.Payload), &r); err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		var items []string
		for _, it := range r.Items {
			items = append(items, it.String())
		}
		d := Doc{Seq: r.RevocationSeq, Items: items, Checkpoint: true, CheckpointBase: *r.CheckpointBase, CheckpointSet: r.CheckpointSet,
			Part: int(r.Part), Parts: int(r.Parts), HeadDigest: r.HeadDigest, Recovery: true, Payload: []byte(in.Payload)}
		st := State{Threshold: 1}
		got := string(st.Install(d, Signed{TrustRoot: true}))
		if got == string(refusal.OK) {
			got = "accepted"
		}
		draft := &Draft{Set: Set{ID: r.CheckpointSet, Parts: []Part{{Part: d.Part, Parts: d.Parts, Base: d.CheckpointBase, Seq: d.Seq}}},
			Items: [][]string{items}, Heads: []string{r.HeadDigest}, Recovery: true, Payloads: [][]byte{[]byte(in.Payload)}}
		src := "accepted"
		if _, err := VerifySource([]Policy{{Version: 1, Threshold: 1, TrustRootSigned: true}}, nil, nil, draft, SignContext{}); err != nil {
			src = err.(*SourceError).Reason
			if src == "draft_head" {
				src = string(refusal.Schema)
			}
		}
		if got != ex.Result || src != ex.Result {
			t.Errorf("%s: install %s, VerifySource %s, want %s", c.Name, got, src, ex.Result)
		}
	}
}
