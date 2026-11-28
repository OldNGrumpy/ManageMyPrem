// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package revocation

import (
	"reflect"
	"sort"
	"testing"

	"mmp/common/internal/vectors"
)

func run(t *testing.T, set string) {
	for _, c := range vectors.Load(t, set) {
		var in struct {
			State struct {
				Held    int64    `json:"held_seq"`
				Trusted []string `json:"trusted"`
				Union   []string `json:"union"`
				Thr     int      `json:"catalog_threshold"`
				Head    *string  `json:"head_digest"`
			}
			Envelopes []struct {
				Seq            int64    `json:"seq"`
				Signers        []string `json:"signers"`
				TrustRoot      bool     `json:"trust_root"`
				Items          []string `json:"items"`
				Checkpoint     bool     `json:"checkpoint"`
				CheckpointBase int64    `json:"checkpoint_base"`
				Digest         *string  `json:"digest"`
				PrevDigest     *string  `json:"prev_digest"`
				HeadDigest     *string  `json:"head_digest"`
				Recovery       bool     `json:"recovery"`
				CheckpointSet  string   `json:"checkpoint_set"`
				Part           int      `json:"part"`
				Parts          int      `json:"parts"`
				Payload        string   `json:"payload"` // recovery parts: the signed payload (N246)
			}
		}
		var ex struct {
			Results []string
			Held    int64 `json:"held_seq"`
			Union   []string
			Head    *string `json:"head_digest"`
		}
		vectors.Must(t, c.Input, &in)
		vectors.Must(t, c.Expect, &ex)
		trusted := map[string]bool{}
		for _, k := range in.State.Trusted {
			trusted[k] = true
		}
		s := State{Held: in.State.Held, Union: map[string]bool{}, Threshold: in.State.Thr, Head: str(in.State.Head)}
		for _, x := range in.State.Union {
			s.Union[x] = true
		}
		var got []string
		for _, e := range in.Envelopes {
			var valid []string // what envelope.ValidKeys would return: trusted signers only
			for _, k := range e.Signers {
				if trusted[k] {
					valid = append(valid, k)
				}
			}
			r := string(s.Install(Doc{Seq: e.Seq, Items: e.Items, Checkpoint: e.Checkpoint, CheckpointBase: e.CheckpointBase,
				Digest: str(e.Digest), PrevDigest: str(e.PrevDigest), HeadDigest: str(e.HeadDigest),
				Recovery: e.Recovery, CheckpointSet: e.CheckpointSet, Part: e.Part, Parts: e.Parts, Payload: bytesOf(e.Payload)}, Signed{e.TrustRoot, valid}))
			if r == "" {
				r = "accepted"
			}
			got = append(got, r)
		}
		u := []string{}
		for k := range s.Union {
			u = append(u, k)
		}
		sort.Strings(u)
		if ex.Union == nil {
			ex.Union = []string{}
		}
		if ex.Head != nil || in.State.Head != nil {
			if s.Head != str(ex.Head) {
				t.Errorf("%s: head %q, want %q", c.Name, s.Head, str(ex.Head))
			}
		}
		if !reflect.DeepEqual(got, ex.Results) || s.Held != ex.Held || !reflect.DeepEqual(u, ex.Union) {
			t.Errorf("%s: got %v held %d union %v, want %v held %d union %v", c.Name, got, s.Held, u, ex.Results, ex.Held, ex.Union)
		}
	}
}

func TestRevocation(t *testing.T)          { run(t, "revocation") }
func TestLifecycleEnrollment(t *testing.T) { run(t, "lifecycle_enrollment") }
func TestRevocationChain(t *testing.T)     { run(t, "revocation_chain") }

// str maps a JSON string-or-null to Go's "" convention.
func str(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// TestRecoveryHeadPayload runs the recovery_head set (change list v2.15 N39) over real payload bytes.
func TestRecoveryHeadPayload(t *testing.T) {
	for _, c := range vectors.Load(t, "recovery_head") {
		var in struct {
			Payload string `json:"payload"`
		}
		var ex struct {
			Head  string `json:"head"`
			Error string `json:"error"`
		}
		vectors.Must(t, c.Input, &in)
		vectors.Must(t, c.Expect, &ex)
		head, code := RecoveryHeadPayload([]byte(in.Payload))
		if head != ex.Head || string(code) != ex.Error {
			t.Errorf("%s: got %q %q, want %q %q", c.Name, head, code, ex.Head, ex.Error)
		}
	}
}

// bytesOf is nil for "" (no payload in the vector).
func bytesOf(s string) []byte {
	if s == "" {
		return nil
	}
	return []byte(s)
}
