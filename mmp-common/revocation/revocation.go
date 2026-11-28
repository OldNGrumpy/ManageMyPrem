// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package revocation applies REVOCATION objects (LLD Common 5.7) with the C2 signer rule: one catalog signer
// is enough only for task_digest/config_digest items outside a checkpoint; task_id, approver_key, standing_id
// and checkpoints need the catalog signer threshold (the "privileged" threshold), or the trust root.
//
// Checkpoints come as sets (change list v2.10 N7, N8): a set is identified by CheckpointSet, a part by
// (CheckpointSet, Part); part 1 has CheckpointBase 0 and part k > 1 the Seq of part k-1, so the union of a set's parts
// is every item revoked up to its last part's Seq, and every prefix covers everything revoked up to its own last Seq
// (CheckCoverage, change list v2.11 N19). Delivery picks what the server sends a device.
package revocation

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"mmp/common/canon"
	"mmp/common/refusal"
)

// Doc is the part of the REVOCATION payload the rule needs.
type Doc struct {
	Seq            int64    // revocation_seq; for a checkpoint part the highest seq it covers
	Items          []string // "<kind>:<value>"
	Checkpoint     bool
	CheckpointBase int64  // checkpoints: 0 for part 1, else the Seq of the previous part
	CheckpointSet  string // checkpoints: unique set ID (N8)
	Part, Parts    int    // checkpoints: 1..Parts
	Digest         string // ordinary: this envelope's object digest (computed on receipt, N28)
	PrevDigest     string // ordinary: prev_digest, the object digest of revocation Seq-1 ("" for seq 1, N28)
	HeadDigest     string // checkpoints: head_digest, the object digest of the ordinary revocation at Seq (N28)
	Recovery       bool   // checkpoints: declared recovery set (N32); its HeadDigest must be its recovery head (N34)
	// Payload is the signed payload bytes of a recovery part: its head is RecoveryHeadPayload over them (N39, HLD
	// R191), the one form the executor, the server's import and VerifySource use (N246). Without it a recovery part
	// is refused.
	Payload []byte
}

// RecoveryDomain separates the recovery head from every other SHA-256 use (change list v2.14 N38).
const RecoveryDomain = "MMP-RECOVERY-HEAD-v1\x00"

// RecoveryHeadPayload is a recovery part's head_digest over the real signed payload (change list v2.15 N39, HLD
// R187): "sha256:" + SHA-256 of RecoveryDomain followed by the JCS form of the payload with only the head_digest
// member removed; every other member is covered exactly as signed. The payload is parsed strictly (L1: a duplicate
// member or a float is E_NONCANONICAL); a payload that isn't a JSON object is E_SCHEMA. Executor, server import and
// mmp-sign all use this function.
func RecoveryHeadPayload(payload []byte) (string, refusal.Code) {
	v, err := canon.Parse(payload)
	if err != nil {
		return "", refusal.NonCanonical
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return "", refusal.Schema
	}
	delete(obj, "head_digest")
	b, err := canon.Canonical(obj)
	if err != nil {
		return "", refusal.NonCanonical
	}
	h := sha256.Sum256(append([]byte(RecoveryDomain), b...))
	return "sha256:" + hex.EncodeToString(h[:]), refusal.OK
}

// headOK reports whether head is the recovery head of the signed payload (RecoveryHeadPayload). A missing or
// unparseable payload never matches.
func headOK(payload []byte, head string) bool {
	if len(payload) == 0 {
		return false
	}
	h, code := RecoveryHeadPayload(payload)
	return code == refusal.OK && h == head
}

// Signed says who signed: TrustRoot when the trust root signature verified, else the distinct trusted catalog
// keys with a valid signature (envelope.Opened.ValidKeys).
type Signed struct {
	TrustRoot bool
	Catalog   []string
}

type State struct {
	Held      int64
	Union     map[string]bool
	Threshold int    // catalog signer threshold for privileged objects
	Head      string // N28: object digest of the newest revocation held ("" before any)
}

// Needed returns how many catalog signers d needs.
func (s *State) Needed(d Doc) int { return needed(d.Items, d.Checkpoint, s.Threshold) }

// needed is the C2 rule: one catalog signer for an ordinary revocation of task_digest/config_digest items only,
// the catalog threshold for anything else and for every checkpoint part.
func needed(items []string, checkpoint bool, threshold int) int {
	need := 1
	if checkpoint {
		need = threshold
	}
	for _, it := range items {
		if kind, _, _ := strings.Cut(it, ":"); kind != "task_digest" && kind != "config_digest" {
			need = threshold
		}
	}
	return max(need, 1)
}

// Install checks signers and sequence, then merges the items. State is unchanged on refusal.
// An ordinary revocation needs Seq = Held+1; a checkpoint part needs CheckpointBase <= Held < Seq, so a part of an
// older set at a seq the device already holds is refused as a rollback (harmless). N28 chain: an ordinary
// revocation must carry PrevDigest = Head (else E_REVOCATION_FORK) and moves Head to its Digest; a checkpoint part
// moves Head to its HeadDigest.
func (s *State) Install(d Doc, by Signed) refusal.Code {
	if d.Recovery { // N37: trust root only, and the shape is checked here, not only at the server's import
		if !by.TrustRoot {
			return refusal.SigThreshold
		}
		if !d.Checkpoint || d.Part != 1 || d.Parts != 1 || d.CheckpointBase != 0 {
			return refusal.Schema
		}
	}
	if !by.TrustRoot {
		seen := map[string]bool{}
		for _, k := range by.Catalog {
			seen[k] = true
		}
		if len(seen) < s.Needed(d) {
			return refusal.SigThreshold
		}
	}
	switch {
	case d.Seq <= s.Held:
		return refusal.VersionRollback
	case d.Checkpoint && s.Held < d.CheckpointBase:
		return refusal.RevocationGap
	case !d.Checkpoint && d.Seq != s.Held+1:
		return refusal.RevocationGap
	case !d.Checkpoint && d.PrevDigest != s.Head:
		return refusal.RevocationFork
	case d.Checkpoint && d.Recovery && !headOK(d.Payload, d.HeadDigest):
		return refusal.Schema
	}
	s.Held = d.Seq
	if d.Checkpoint {
		s.Head = d.HeadDigest
	} else {
		s.Head = d.Digest
	}
	if s.Union == nil {
		s.Union = map[string]bool{}
	}
	for _, it := range d.Items {
		s.Union[it] = true
	}
	return refusal.OK
}

// Revoked reports whether an item ("task_digest:sha256:…", "approver_key:…") is revoked.
func (s *State) Revoked(item string) bool { return s.Union[item] }

// Part is the identity and sequence range of one checkpoint part.
type Part struct {
	Part, Parts int
	Base, Seq   int64 // checkpoint_base, revocation_seq
}

// Set is a checkpoint set with its parts in order.
type Set struct {
	ID    string
	Parts []Part
}

// Check reports whether s is complete: parts 1..n in order, part 1 based on 0, every later part on the previous Seq.
func (s *Set) Check() error {
	if len(s.Parts) == 0 {
		return fmt.Errorf("checkpoint set %s: no parts", s.ID)
	}
	var prev int64
	for i, p := range s.Parts {
		if p.Part != i+1 || p.Parts != len(s.Parts) || p.Base != prev || p.Seq <= prev {
			return fmt.Errorf("checkpoint set %s: part %d breaks the chain", s.ID, i+1)
		}
		prev = p.Seq
	}
	return nil
}

// Revoked is one ordinary revocation as the server stores it: its seq and items.
type Revoked struct {
	Seq   int64
	Items []string
}

// CoverageError says which part of a set breaks the prefix rule (CheckCoverage) and why.
type CoverageError struct {
	Set    string
	Part   int    // 1-based
	Reason string // "missing", "unknown" or "early"
	Item   string // the lowest offending item
}

func (e *CoverageError) Error() string {
	return fmt.Sprintf("checkpoint set %s: part %d %s %s", e.Set, e.Part, e.Reason, e.Item)
}

// CheckCoverage enforces the prefix rule (change list v2.11 N19, review 5 #2). The executor sets held to a part's Seq
// as soon as it installs that part, so every prefix of a set must be a complete checkpoint on its own. For each part k:
//   - the union of parts 1..k contains every item of every ordinary revocation with Seq <= part k's Seq ("missing");
//   - part k holds no item that no ordinary revocation revoked ("unknown");
//   - part k holds no item first revoked after part k's Seq ("early").
//
// An item repeated in a later part is allowed. items[i] are the items of s.Parts[i]; ordinary may be in any order.
// The executor can't check this (it doesn't see the ordinary revocations): mmp-sign and the server's import do.
// Call Check first; CheckCoverage assumes a well-formed chain.
func (s *Set) CheckCoverage(items [][]string, ordinary []Revoked) error {
	if len(items) != len(s.Parts) {
		return fmt.Errorf("checkpoint set %s: %d item lists for %d parts", s.ID, len(items), len(s.Parts))
	}
	first := map[string]int64{}
	for _, r := range ordinary {
		for _, it := range r.Items {
			if f, ok := first[it]; !ok || r.Seq < f {
				first[it] = r.Seq
			}
		}
	}
	union := map[string]bool{}
	for k, p := range s.Parts {
		for _, it := range items[k] {
			union[it] = true
		}
		var missing, unknown, early string
		for it, f := range first {
			if f <= p.Seq && !union[it] && (missing == "" || it < missing) {
				missing = it
			}
		}
		for _, it := range items[k] {
			f, ok := first[it]
			switch {
			case !ok && (unknown == "" || it < unknown):
				unknown = it
			case ok && f > p.Seq && (early == "" || it < early):
				early = it
			}
		}
		switch {
		case missing != "":
			return &CoverageError{s.ID, p.Part, "missing", missing}
		case unknown != "":
			return &CoverageError{s.ID, p.Part, "unknown", unknown}
		case early != "":
			return &CoverageError{s.ID, p.Part, "early", early}
		}
	}
	return nil
}

// Ref names one envelope to send: a checkpoint part (Set != "") or an ordinary revocation by Seq.
type Ref struct {
	Set  string
	Part int
	Seq  int64
}

func (r Ref) String() string {
	if r.Set != "" {
		return fmt.Sprintf("set:%s/part:%d", r.Set, r.Part)
	}
	return fmt.Sprintf("rev:%d", r.Seq)
}

// Delivery returns the revocation envelopes the server sends a device holding held (LLD Server 5.5, N7):
// when held is below the newest set's last part, the parts of that set from the one with Base <= held < Seq onwards,
// then the ordinary revocations above the set's last Seq; otherwise the ordinary revocations above held. newest is
// the newest set by creation (nil if none; it must pass Check), ordinary the seqs of all ordinary revocations in
// ascending order. max > 0 limits the answer (the device applies it and asks again with its new held seq).
func Delivery(held int64, newest *Set, ordinary []int64, max int) []Ref {
	var out []Ref
	after := held
	if newest != nil && len(newest.Parts) > 0 && held < newest.Parts[len(newest.Parts)-1].Seq {
		for i, p := range newest.Parts {
			if p.Base <= held && held < p.Seq {
				for _, q := range newest.Parts[i:] {
					out = append(out, Ref{Set: newest.ID, Part: q.Part, Seq: q.Seq})
				}
				break
			}
		}
		after = newest.Parts[len(newest.Parts)-1].Seq
	}
	for _, seq := range ordinary {
		if seq > after {
			out = append(out, Ref{Seq: seq})
		}
	}
	if max > 0 && len(out) > max {
		out = out[:max]
	}
	return out
}
