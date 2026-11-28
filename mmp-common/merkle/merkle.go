// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package merkle builds batch roots and verifies inclusion proofs for batch approvals (LLD Common 6.5, 10.1, 13):
//
//	leaf(job)  = SHA-256(0x00 ‖ job object_digest)
//	node(l, r) = SHA-256(0x01 ‖ l ‖ r)
//
// The last node of an odd level is promoted unchanged, never duplicated. Leaves are ordered byte-wise on the
// lowercase, hyphenated job_id string (D14). The proof travels next to the job, unsigned (F1), and its count must
// equal the count the approver signed (F5), because for some indexes one path fits more than one count.
// The server (seal a batch), mmp-approve (rebuild the root) and the executor (verify a proof) share it.
package merkle

import (
	"bytes"
	"crypto/sha256"
	"regexp"
	"sort"

	"mmp/common/ids"
	"mmp/common/refusal"
)

const (
	MaxLeaves = 10000 // Common 13
	MaxProof  = 14    // ceil(log2(10000))
)

var reJobID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Job is one batch member: its job_id and its object digest ("sha256:" + 64 hex).
type Job struct {
	ID     string `json:"job_id"`
	Digest string `json:"digest"`
}

// Proof is the batch_proof next to a job in a WorkResponse (Common 10.1).
type Proof struct {
	Root  string   `json:"root"`
	Index int      `json:"index"`
	Count int      `json:"count"`
	Proof []string `json:"proof"`
}

// Subject is the signed APPROVAL.subject of a batch (Common 5.9).
type Subject struct {
	BatchRoot string `json:"batch_root"`
	Count     int    `json:"count"`
}

// Batch is a sealed batch: job IDs in leaf order, the root, and one proof per leaf (same order).
type Batch struct {
	Order  []string
	Root   string
	Proofs [][]string
}

// BuildError says why a batch can't be built; Reason is one of empty, too_many, bad_job_id, bad_digest,
// duplicate_job_id, duplicate_digest.
type BuildError struct{ Reason string }

func (e *BuildError) Error() string { return "merkle: " + e.Reason }

func Leaf(digest [32]byte) [32]byte {
	var b [33]byte
	copy(b[1:], digest[:])
	return sha256.Sum256(b[:])
}

func Node(l, r [32]byte) [32]byte {
	var b [65]byte
	b[0] = 0x01
	copy(b[1:33], l[:])
	copy(b[33:], r[:])
	return sha256.Sum256(b[:])
}

func parse(d string) ([32]byte, bool) {
	var out [32]byte
	b, err := ids.ParseDigest(d)
	if err != nil {
		return out, false
	}
	copy(out[:], b)
	return out, true
}

// Build orders jobs by job_id and returns the root and every proof. Job IDs and digests must be unique (N87).
func Build(jobs []Job) (*Batch, error) {
	if len(jobs) == 0 {
		return nil, &BuildError{"empty"}
	}
	if len(jobs) > MaxLeaves {
		return nil, &BuildError{"too_many"}
	}
	for _, j := range jobs {
		if !reJobID.MatchString(j.ID) {
			return nil, &BuildError{"bad_job_id"}
		}
		if _, ok := parse(j.Digest); !ok {
			return nil, &BuildError{"bad_digest"}
		}
	}
	seenID, seenDigest := map[string]bool{}, map[string]bool{}
	for _, j := range jobs {
		if seenID[j.ID] {
			return nil, &BuildError{"duplicate_job_id"}
		}
		seenID[j.ID] = true
	}
	for _, j := range jobs {
		if seenDigest[j.Digest] {
			return nil, &BuildError{"duplicate_digest"}
		}
		seenDigest[j.Digest] = true
	}
	sorted := append([]Job(nil), jobs...)
	sort.Slice(sorted, func(a, b int) bool { return sorted[a].ID < sorted[b].ID }) // Go strings compare byte-wise
	level := make([][32]byte, len(sorted))
	b := &Batch{Order: make([]string, len(sorted)), Proofs: make([][]string, len(sorted))}
	for i, j := range sorted {
		d, _ := parse(j.Digest)
		level[i] = Leaf(d)
		b.Order[i] = j.ID
		b.Proofs[i] = []string{}
	}
	pos := make([]int, len(sorted))
	for i := range pos {
		pos[i] = i
	}
	for len(level) > 1 {
		for leaf, p := range pos {
			if p^1 < len(level) {
				b.Proofs[leaf] = append(b.Proofs[leaf], ids.FormatDigest(level[p^1][:]))
			}
			pos[leaf] = p / 2
		}
		next := make([][32]byte, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			if i+1 < len(level) {
				next = append(next, Node(level[i], level[i+1]))
			} else {
				next = append(next, level[i]) // promoted, never duplicated
			}
		}
		level = next
	}
	b.Root = ids.FormatDigest(level[0][:])
	return b, nil
}

// ProofFor returns the batch_proof of leaf i.
func (b *Batch) ProofFor(i int) Proof {
	return Proof{Root: b.Root, Index: i, Count: len(b.Order), Proof: append([]string{}, b.Proofs[i]...)}
}

// ProofLen is the number of siblings on the path of index in a tree of count leaves.
func ProofLen(index, count int) int {
	n := 0
	for size := count; size > 1; size = (size + 1) / 2 {
		if index^1 < size {
			n++
		}
		index /= 2
	}
	return n
}

// Verify checks that the job with jobDigest is leaf p.Index of the batch the approver signed (subject).
// Every refusal is E_APPROVAL_INVALID; reason is one of format, root_mismatch, count_mismatch, count_range,
// index_range, proof_length, mismatch (checked in that order).
func Verify(jobDigest string, p Proof, s Subject) (refusal.Code, string) {
	bad := func(r string) (refusal.Code, string) { return refusal.ApprovalInvalid, r }
	h, ok := parse(jobDigest)
	root, okRoot := parse(p.Root)
	if !ok || !okRoot {
		return bad("format")
	}
	sibs := make([][32]byte, len(p.Proof))
	for i, x := range p.Proof {
		if sibs[i], ok = parse(x); !ok {
			return bad("format")
		}
	}
	if p.Root != s.BatchRoot {
		return bad("root_mismatch")
	}
	if p.Count != s.Count {
		return bad("count_mismatch")
	}
	if p.Count < 1 || p.Count > MaxLeaves {
		return bad("count_range")
	}
	if p.Index < 0 || p.Index >= p.Count {
		return bad("index_range")
	}
	if len(sibs) != ProofLen(p.Index, p.Count) {
		return bad("proof_length")
	}
	h = Leaf(h)
	k := 0
	for idx, size := p.Index, p.Count; size > 1; size = (size + 1) / 2 {
		if idx^1 < size {
			if idx%2 == 0 {
				h = Node(h, sibs[k])
			} else {
				h = Node(sibs[k], h)
			}
			k++
		}
		idx /= 2
	}
	if !bytes.Equal(h[:], root[:]) {
		return bad("mismatch")
	}
	return refusal.OK, ""
}
