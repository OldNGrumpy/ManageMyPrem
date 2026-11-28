// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package merkle

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"mmp/common/ids"
	"mmp/common/internal/vectors"
	"mmp/common/refusal"
)

func TestVectors(t *testing.T) {
	cases := vectors.Load(t, "merkle")
	b, err := os.ReadFile(filepath.Join(vectors.Dir(t), "merkle.json"))
	if err != nil {
		t.Fatal(err)
	}
	var ops struct {
		Cases []struct {
			Op string `json:"op"`
		} `json:"cases"`
	}
	vectors.Must(t, b, &ops)
	var builds, verifies int
	for n, c := range cases {
		op := ops.Cases[n].Op
		t.Run(c.Name, func(t *testing.T) {
			var in struct {
				Jobs       []Job   `json:"jobs"`
				JobDigest  string  `json:"job_digest"`
				BatchProof Proof   `json:"batch_proof"`
				Subject    Subject `json:"subject"`
			}
			vectors.Must(t, c.Input, &in)
			switch op {
			case "build":
				builds++
				var want struct {
					OK     bool       `json:"ok"`
					Error  string     `json:"error"`
					Order  []string   `json:"order"`
					Root   string     `json:"root"`
					Proofs [][]string `json:"proofs"`
				}
				vectors.Must(t, c.Expect, &want)
				b, err := Build(in.Jobs)
				if !want.OK {
					var be *BuildError
					if !errors.As(err, &be) || be.Reason != want.Error {
						t.Fatalf("got %v, want %s", err, want.Error)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(b.Order, want.Order) || b.Root != want.Root || !reflect.DeepEqual(b.Proofs, want.Proofs) {
					t.Fatalf("got %+v\nwant %+v", b, want)
				}
				// every proof of a built batch verifies against its own subject
				byID := map[string]string{}
				for _, j := range in.Jobs {
					byID[j.ID] = j.Digest
				}
				for i, id := range b.Order {
					if code, r := Verify(byID[id], b.ProofFor(i), Subject{b.Root, len(b.Order)}); code != refusal.OK {
						t.Fatalf("leaf %d: %s %s", i, code, r)
					}
				}
			case "verify":
				verifies++
				var want struct {
					Code   refusal.Code `json:"code"`
					Reason string       `json:"reason"`
				}
				vectors.Must(t, c.Expect, &want)
				code, reason := Verify(in.JobDigest, in.BatchProof, in.Subject)
				if code != want.Code || reason != want.Reason {
					t.Fatalf("got %s %q, want %s %q", code, reason, want.Code, want.Reason)
				}
			default:
				t.Fatalf("unknown op %q", op)
			}
		})
	}
	t.Logf("%d cases (%d build, %d verify)", len(cases), builds, verifies)
}

func digestN(i int) string {
	h := sha256.Sum256([]byte(fmt.Sprint("job-", i)))
	return ids.FormatDigest(h[:])
}

// The size limits are not in the vector file (a 10,001-leaf case would be 1 MiB of JSON).
func TestLimits(t *testing.T) {
	jobs := make([]Job, MaxLeaves+1)
	for i := range jobs {
		jobs[i] = Job{ID: fmt.Sprintf("0193c000-0000-7000-8000-%012x", i), Digest: digestN(i)}
	}
	var be *BuildError
	if _, err := Build(jobs); !errors.As(err, &be) || be.Reason != "too_many" {
		t.Fatalf("10,001 jobs: %v", err)
	}
	b, err := Build(jobs[:MaxLeaves])
	if err != nil {
		t.Fatal(err)
	}
	longest := 0
	for i := range b.Order {
		longest = max(longest, len(b.Proofs[i]))
	}
	if longest != MaxProof {
		t.Fatalf("longest proof %d, want %d", longest, MaxProof)
	}
	for _, i := range []int{0, 4999, 9998, 9999} {
		if code, r := Verify(jobs[i].Digest, b.ProofFor(i), Subject{b.Root, MaxLeaves}); code != refusal.OK {
			t.Fatalf("leaf %d: %s %s", i, code, r)
		}
	}
}
