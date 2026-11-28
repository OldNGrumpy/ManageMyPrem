// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package revocation

import (
	"reflect"
	"sort"
	"testing"

	"mmp/common/internal/vectors"
)

type vecEnv struct {
	Seq            int64    `json:"seq"`
	Items          []string `json:"items"`
	Signers        []string `json:"signers"`
	TrustRoot      bool     `json:"trust_root"`
	Part           int      `json:"part"`
	Parts          int      `json:"parts"`
	CheckpointBase int64    `json:"checkpoint_base"`
	Digest         string   `json:"digest"`      // N28
	HeadDigest     string   `json:"head_digest"` // N28
	Recovery       bool     `json:"recovery"`    // N32
	Payload        string   `json:"payload"`     // N246: a recovery part's signed payload
}

type vecRound struct {
	HeldBefore int64    `json:"held_before"`
	Sent       []string `json:"sent"`
	Results    []string `json:"results"`
}

// TestCheckpointDelivery runs every checkpoint_delivery case end to end: the server side picks envelopes with
// Delivery, the device installs them with Install (signers counted only if trusted now), round after round.
func TestCheckpointDelivery(t *testing.T) {
	for _, c := range vectors.Load(t, "checkpoint_delivery") {
		var in struct {
			Device struct {
				Held    int64    `json:"held_seq"`
				Trusted []string `json:"trusted"`
				Thr     int      `json:"catalog_threshold"`
				Union   []string `json:"union"`
			}
			Server struct {
				Sets []struct {
					ID    string   `json:"id"`
					Parts []vecEnv `json:"parts"`
				} `json:"checkpoint_sets"`
				Revocations []vecEnv `json:"revocations"`
			}
			Max int `json:"max"`
		}
		var ex struct {
			Rounds  []vecRound
			Held    int64 `json:"held_seq"`
			Union   []string
			Stalled bool
		}
		vectors.Must(t, c.Input, &in)
		vectors.Must(t, c.Expect, &ex)

		// server side: envelopes by Ref, the newest set, the ordinary seqs
		type env struct {
			doc Doc
			v   vecEnv
		}
		byRef := map[Ref]env{}
		var newest *Set
		for _, s := range in.Server.Sets {
			set := &Set{ID: s.ID}
			for _, p := range s.Parts {
				set.Parts = append(set.Parts, Part{Part: p.Part, Parts: p.Parts, Base: p.CheckpointBase, Seq: p.Seq})
				byRef[Ref{Set: s.ID, Part: p.Part, Seq: p.Seq}] = env{Doc{Seq: p.Seq, Items: p.Items, Checkpoint: true,
					CheckpointBase: p.CheckpointBase, CheckpointSet: s.ID, Part: p.Part, Parts: p.Parts}, p}
			}
			if err := set.Check(); err != nil {
				t.Fatalf("%s: %v", c.Name, err)
			}
			var items [][]string
			var revoked []Revoked
			for _, p := range s.Parts {
				items = append(items, p.Items)
			}
			for _, r := range in.Server.Revocations {
				revoked = append(revoked, Revoked{r.Seq, r.Items})
			}
			if err := set.CheckCoverage(items, revoked); err != nil {
				t.Fatalf("%s: %v", c.Name, err)
			}
			newest = set // listed in creation order: the last one is the newest
		}
		var ordinary []int64
		for _, r := range in.Server.Revocations {
			ordinary = append(ordinary, r.Seq)
			byRef[Ref{Seq: r.Seq}] = env{Doc{Seq: r.Seq, Items: r.Items}, r}
		}

		// device side
		trusted := map[string]bool{}
		for _, k := range in.Device.Trusted {
			trusted[k] = true
		}
		s := State{Held: in.Device.Held, Union: map[string]bool{}, Threshold: in.Device.Thr}
		for _, x := range in.Device.Union {
			s.Union[x] = true
		}
		var rounds []vecRound
		stalled := false
		for n := 0; ; n++ {
			refs := Delivery(s.Held, newest, ordinary, in.Max)
			if len(refs) == 0 {
				break
			}
			if n == 20 {
				stalled = true
				break
			}
			r := vecRound{HeldBefore: s.Held}
			for _, ref := range refs {
				e, ok := byRef[ref]
				if !ok {
					t.Fatalf("%s: Delivery returned unknown %v", c.Name, ref)
				}
				var valid []string
				for _, k := range e.v.Signers {
					if trusted[k] {
						valid = append(valid, k)
					}
				}
				code := string(s.Install(e.doc, Signed{TrustRoot: e.v.TrustRoot, Catalog: valid}))
				if code == "" {
					code = "accepted"
				}
				r.Sent = append(r.Sent, ref.String())
				r.Results = append(r.Results, code)
			}
			rounds = append(rounds, r)
			if s.Held == r.HeldBefore {
				stalled = true
				break
			}
		}
		u := []string{}
		for k := range s.Union {
			u = append(u, k)
		}
		sort.Strings(u)
		if ex.Union == nil {
			ex.Union = []string{}
		}
		if ex.Rounds == nil {
			ex.Rounds = []vecRound{}
		}
		if rounds == nil {
			rounds = []vecRound{}
		}
		if !reflect.DeepEqual(rounds, ex.Rounds) || s.Held != ex.Held || stalled != ex.Stalled || !reflect.DeepEqual(u, ex.Union) {
			t.Errorf("%s:\n got rounds %v held %d stalled %v union %d items\nwant rounds %v held %d stalled %v union %d items",
				c.Name, rounds, s.Held, stalled, len(u), ex.Rounds, ex.Held, ex.Stalled, len(ex.Union))
		}
	}
}

func TestSetCheck(t *testing.T) {
	ok := Set{ID: "s", Parts: []Part{{1, 2, 0, 100}, {2, 2, 100, 200}}}
	if err := ok.Check(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []Set{
		{ID: "empty"},
		{ID: "base", Parts: []Part{{1, 2, 0, 100}, {2, 2, 50, 200}}},
		{ID: "first", Parts: []Part{{1, 1, 10, 100}}},
		{ID: "count", Parts: []Part{{1, 3, 0, 100}, {2, 3, 100, 200}}},
		{ID: "order", Parts: []Part{{2, 2, 0, 100}, {1, 2, 100, 200}}},
	} {
		if bad.Check() == nil {
			t.Errorf("%s: Check accepted a broken set", bad.ID)
		}
	}
}

// TestCheckpointCoverage runs the checkpoint_coverage set (change list v2.11 N19): Check, then CheckCoverage.
func TestCheckpointCoverage(t *testing.T) {
	for _, c := range vectors.Load(t, "checkpoint_coverage") {
		var in struct {
			Set struct {
				ID    string   `json:"id"`
				Parts []vecEnv `json:"parts"`
			}
			Ordinary []vecEnv
		}
		var ex struct {
			OK     bool    `json:"ok"`
			Part   *int    `json:"part"`
			Reason *string `json:"reason"`
		}
		vectors.Must(t, c.Input, &in)
		vectors.Must(t, c.Expect, &ex)
		set := Set{ID: in.Set.ID}
		var items [][]string
		for _, p := range in.Set.Parts {
			set.Parts = append(set.Parts, Part{Part: p.Part, Parts: p.Parts, Base: p.CheckpointBase, Seq: p.Seq})
			items = append(items, p.Items)
		}
		var revoked []Revoked
		for _, r := range in.Ordinary {
			revoked = append(revoked, Revoked{r.Seq, r.Items})
		}
		gotOK, gotPart, gotReason := true, 0, ""
		if err := set.Check(); err != nil {
			gotOK, gotReason = false, "chain"
		} else if err := set.CheckCoverage(items, revoked); err != nil {
			ce, ok := err.(*CoverageError)
			if !ok {
				t.Fatalf("%s: %v", c.Name, err)
			}
			gotOK, gotPart, gotReason = false, ce.Part, ce.Reason
		}
		wantPart, wantReason := 0, ""
		if ex.Part != nil {
			wantPart = *ex.Part
		}
		if ex.Reason != nil {
			wantReason = *ex.Reason
		}
		if gotOK != ex.OK || gotPart != wantPart || gotReason != wantReason {
			t.Errorf("%s: got ok=%v part=%d reason=%q, want ok=%v part=%d reason=%q",
				c.Name, gotOK, gotPart, gotReason, ex.OK, wantPart, wantReason)
		}
	}
}
