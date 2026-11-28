// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package revocation

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strconv"
)

// Policy is what VerifySource needs from one POLICY version: its catalog signers and threshold, and whether the
// envelope verified under the trust root (the chain itself is verified by package policy; this is its outcome).
type Policy struct {
	Version         int
	CatalogSigners  []string
	Threshold       int
	TrustRootSigned bool
	Anchor          *Anchor // checkpoint_anchor: the set signed with a policy that removes a signer (N31)
}

// Anchor is a POLICY's checkpoint_anchor (N31): the checkpoint set signed in the same mmp-sign round as the policy.
type Anchor struct {
	SetID      string
	Parts      []string // object digest of each part, in order
	LastSeq    int64
	HeadDigest string
}

// Draft is the unsigned checkpoint set mmp-sign is asked to sign.
type Draft struct {
	Set
	Items    [][]string // items of each part
	Heads    []string   // head_digest of each part
	Recovery bool       // N32: declared recovery set (signed by the trust root)
	Payloads [][]byte   // the parts' payloads as they will be signed: a recovery part's head is checked over them (N246)
}

// SignContext is what mmp-sign knows locally (N28, N32, N33).
type SignContext struct {
	Journal          []JournalEntry
	Me               string // this signer's key ID ("" = don't check own signatures)
	JournalStart     int64  // first seq the journal covers
	Keystore         *KeystoreHead
	RestoreConfirmed bool
	MaxReportedSeq   int64 // highest revocation seq any device reported (recovery sets)
}

// KeystoreHead is the second copy of the journal's head, kept in the OS key store (N33).
type KeystoreHead struct {
	Count int    `json:"count"`
	Head  string `json:"head"`
}

// Result is what VerifySource returns on success: the tail for the review and, for a recovery set, the declared items
// and the gaps they replace.
type Result struct {
	Tail     []int64
	Declared []string
	Gaps     []int64
}

// SignedPart is one part of a stored checkpoint set with its items and signers.
type SignedPart struct {
	Part
	Items      []string
	Signers    []string // distinct catalog key IDs with a valid signature
	TrustRoot  bool
	HeadDigest string // head_digest: object digest of the ordinary revocation at this part's seq (N28)
	Digest     string // this part's own object digest (matched against the journal, N28)
	Recovery   bool   // a declared recovery set (N32): trust root, one part, its recovery head (N36–N38)
	Payload    []byte // the part's signed payload: a recovery part's head is RecoveryHeadPayload over it (N246)
}

// Baseline is the newest earlier checkpoint set and the policy version recorded when the server imported it.
type Baseline struct {
	PolicyVersion int
	ID            string
	Parts         []SignedPart
}

// SourceRev is one ordinary revocation in a checkpoint draft's source, with the policy version recorded at import.
type SourceRev struct {
	Seq           int64
	Items         []string
	Signers       []string
	TrustRoot     bool
	PolicyVersion int    // recorded at import; 0 = recovered from devices with no import record (N29)
	Digest        string // object digest (N28)
	PrevDigest    string // prev_digest ("" for seq 1, N28)
}

// JournalEntry is one line of mmp-sign's local journal (N28): every object the signer signs, chained by SHA-256 so
// an edited entry shows. The chain alone can't show removal of the newest entries; that takes the key store copy of
// the head (journal_rolled_back) or the history (journal_missing) (N33, HLD R186). Kind is "revocation" (Ref = the
// seq) or "checkpoint" (Ref = "<set>/<part>").
type JournalEntry struct {
	Kind, Ref, Digest string
	Prev, Hash        string // Prev = Hash of the previous entry ("" for the first)
}

// JournalHash is the SHA-256 (hex) of "prev|kind|ref|digest".
func JournalHash(prev, kind, ref, digest string) string {
	h := sha256.Sum256([]byte(prev + "|" + kind + "|" + ref + "|" + digest))
	return hex.EncodeToString(h[:])
}

// SourceError says why mmp-sign refuses a checkpoint draft. Reason is one of chain, policy_record, baseline_chain,
// baseline_sig, baseline_head, baseline_unanchored, gap, fork, source_sig, recovery_shape, recovery_seq, draft_chain, draft_end,
// prefix_missing, prefix_unknown, prefix_early, draft_head, journal_corrupt, journal_rolled_back, journal_ahead,
// journal_mismatch, journal_missing, anchor_not_reached, anchor_mismatch (N40). At is the policy version (chain), part number, seq,
// journal index, "<set>/<part>", the string "baseline", or nil.
type SourceError struct {
	Reason string
	At     any
}

func (e *SourceError) Error() string {
	return fmt.Sprintf("checkpoint draft refused: %s at %v", e.Reason, e.At)
}

func signedBy(signers []string, trustRoot bool, items []string, checkpoint bool, p Policy) bool {
	if trustRoot {
		return true
	}
	trusted := map[string]bool{}
	for _, k := range p.CatalogSigners {
		trusted[k] = true
	}
	valid := map[string]bool{}
	for _, k := range signers {
		if trusted[k] {
			valid[k] = true
		}
	}
	return len(valid) >= needed(items, checkpoint, p.Threshold)
}

// VerifySource is what mmp-sign checks before it signs a new checkpoint set. Order (reason names in SourceError):
//  1. policies is the POLICY chain in order (versions 1..n, each verified under the trust root) — chain;
//  2. the local journal's hash chain (journal_corrupt) and, unless a restore was confirmed, the key store copy of its
//     head (journal_rolled_back; N33);
//  3. base (nil before the first set): recorded policy (policy_record), well formed (baseline_chain), C2 checkpoint
//     rule under its recorded policy (baseline_sig), and anchored (N31, baseline_unanchored): equal to the
//     checkpoint_anchor of a POLICY in the verified chain (the trust root signed it), or satisfying the C2 checkpoint rule under the current policy,
//     or present with the same digests in this signer's journal;
//  4. source: contiguous from the baseline's end (gap; a recovery draft may span gaps, N32), linked by prev_digest
//     (fork; N28), each under its recorded policy (policy_record, source_sig) or, if recovered (PolicyVersion 0),
//     under some policy between the surrounding records (N29);
//  5. draft: a recovery set is one part based on 0, above every reported seq (recovery_shape, recovery_seq) and
//     holds every known item (prefix_missing), its other items are declared; otherwise well formed (draft_chain),
//     ending at the last source seq (draft_end), prefix rule (prefix_*), head digests (draft_head);
//  6. journal content: nothing signed above the end (journal_ahead), no different digest (journal_mismatch), and
//     everything in the history carrying this signer's key from JournalStart on is in the journal (journal_missing).
//
// It returns the tail (source seqs after the last one signed by a current signer or the trust root), and for a
// recovery set the declared items and the gaps. Accepting a forged old revocation only revokes more; dropping a real
// one re-enables something revoked, so completeness is checked as strictly as signatures.
func VerifySource(policies []Policy, base *Baseline, source []SourceRev, draft *Draft, ctx SignContext) (Result, error) {
	bad := func(r string, at any) (Result, error) { return Result{}, &SourceError{r, at} }
	pol := map[int]Policy{}
	for i, p := range policies {
		if p.Version != i+1 || !p.TrustRootSigned {
			return bad("chain", p.Version)
		}
		pol[p.Version] = p
	}
	cur := policies[len(policies)-1]
	prev := ""
	for i, j := range ctx.Journal {
		if j.Prev != prev || j.Hash != JournalHash(prev, j.Kind, j.Ref, j.Digest) {
			return bad("journal_corrupt", i)
		}
		prev = j.Hash
	}
	if ks := ctx.Keystore; ks != nil && !ctx.RestoreConfirmed {
		if len(ctx.Journal) < ks.Count || (ks.Count > 0 && ctx.Journal[ks.Count-1].Hash != ks.Head) {
			return bad("journal_rolled_back", len(ctx.Journal))
		}
	}
	jparts := map[string]string{}
	jrevs := map[int64]string{}
	for _, j := range ctx.Journal {
		switch j.Kind {
		case "checkpoint":
			jparts[j.Ref] = j.Digest
		case "revocation":
			q, err := strconv.ParseInt(j.Ref, 10, 64)
			if err != nil {
				return bad("journal_corrupt", j.Ref)
			}
			jrevs[q] = j.Digest
		}
	}

	var baseEnd int64
	lastPV := 1
	var revoked []Revoked
	known := map[int64]string{} // seq -> object digest of the ordinary revocation at that seq
	bpd := map[string]string{}  // "<set>/<part>" -> baseline part digest
	if base != nil {
		recovered := base.PolicyVersion == 0 // N35: came back only from devices, no import record
		bp, ok := pol[base.PolicyVersion]
		if !ok && !recovered {
			return bad("policy_record", "baseline")
		}
		set := Set{ID: base.ID}
		for _, p := range base.Parts {
			set.Parts = append(set.Parts, p.Part)
		}
		if set.Check() != nil {
			return bad("baseline_chain", nil)
		}
		for _, p := range base.Parts {
			if p.Recovery { // N36–N38: a recovery set as baseline
				if !p.TrustRoot {
					return bad("baseline_sig", p.Part.Part)
				}
				if len(base.Parts) != 1 || p.Base != 0 {
					return bad("baseline_chain", nil)
				}
				if !headOK(p.Payload, p.HeadDigest) {
					return bad("baseline_head", p.Part.Part)
				}
			} else if !recovered && !signedBy(p.Signers, p.TrustRoot, p.Items, true, bp) {
				return bad("baseline_sig", p.Part.Part)
			}
			revoked = append(revoked, Revoked{p.Seq, p.Items})
		}
		if !anchored(base, policies, cur, jparts, !recovered) {
			return bad("baseline_unanchored", nil)
		}
		last := base.Parts[len(base.Parts)-1]
		baseEnd, lastPV = last.Seq, max(base.PolicyVersion, 1)
		for _, p := range base.Parts {
			known[p.Seq] = p.HeadDigest
			bpd[base.ID+"/"+strconv.Itoa(p.Part.Part)] = p.Digest
		}
	}
	head := known[baseEnd]
	expect := baseEnd + 1
	var gaps []int64
	for k, r := range source {
		if r.Seq != expect {
			if !draft.Recovery || r.Seq < expect {
				return bad("gap", expect)
			}
			for g := expect; g < r.Seq; g++ {
				gaps = append(gaps, g)
			}
			head = r.PrevDigest // the chain restarts after a gap nobody could fill (N32)
		}
		if r.PrevDigest != head {
			return bad("fork", r.Seq)
		}
		if r.PolicyVersion == 0 {
			hi := len(policies)
			for _, q := range source[k+1:] {
				if q.PolicyVersion != 0 {
					hi = q.PolicyVersion
					break
				}
			}
			if _, ok := pol[hi]; !ok || hi < lastPV {
				return bad("policy_record", r.Seq)
			}
			fits := false
			for v := lastPV; v <= hi && !fits; v++ {
				fits = signedBy(r.Signers, r.TrustRoot, r.Items, false, pol[v])
			}
			if !fits {
				return bad("source_sig", r.Seq)
			}
		} else {
			p, ok := pol[r.PolicyVersion]
			if !ok || r.PolicyVersion < lastPV {
				return bad("policy_record", r.Seq)
			}
			if !signedBy(r.Signers, r.TrustRoot, r.Items, false, p) {
				return bad("source_sig", r.Seq)
			}
			lastPV = r.PolicyVersion
		}
		revoked = append(revoked, Revoked{r.Seq, r.Items})
		expect, head = r.Seq+1, r.Digest
		known[r.Seq] = r.Digest
	}
	end := expect - 1

	res := Result{Tail: []int64{}}
	if draft.Recovery {
		ps := draft.Parts
		if len(ps) != 1 || ps[0].Part != 1 || ps[0].Parts != 1 || ps[0].Base != 0 || len(draft.Items) != 1 {
			return bad("recovery_shape", nil)
		}
		if ps[0].Seq <= max(end, ctx.MaxReportedSeq) {
			return bad("recovery_seq", ps[0].Seq)
		}
		have := map[string]bool{}
		for _, it := range draft.Items[0] {
			have[it] = true
		}
		knownItems := map[string]bool{}
		for _, r := range revoked {
			for _, it := range r.Items {
				knownItems[it] = true
				if !have[it] {
					return bad("prefix_missing", 1)
				}
			}
		}
		if len(draft.Heads) != 1 || len(draft.Payloads) != 1 || !headOK(draft.Payloads[0], draft.Heads[0]) {
			return bad("draft_head", 1) // N34
		}
		res.Declared = []string{}
		for _, it := range draft.Items[0] {
			if !knownItems[it] {
				res.Declared = append(res.Declared, it)
			}
		}
		sort.Strings(res.Declared)
		res.Gaps = gaps
		if res.Gaps == nil {
			res.Gaps = []int64{}
		}
	} else {
		if draft.Check() != nil {
			return bad("draft_chain", nil)
		}
		if e := draft.Parts[len(draft.Parts)-1].Seq; e != end {
			return bad("draft_end", e)
		}
		if err := draft.CheckCoverage(draft.Items, revoked); err != nil {
			ce := err.(*CoverageError)
			return bad("prefix_"+ce.Reason, ce.Part)
		}
		if len(draft.Heads) != len(draft.Parts) {
			return bad("draft_head", nil)
		}
		for i, p := range draft.Parts {
			if d, ok := known[p.Seq]; !ok || d != draft.Heads[i] {
				return bad("draft_head", p.Part)
			}
		}
	}

	// N40: reach the latest anchor in the chain, and agree with it when the baseline is older.
	var latest *Anchor
	for i := range policies {
		if a := policies[i].Anchor; a != nil && (latest == nil || a.LastSeq > latest.LastSeq) {
			latest = a
		}
	}
	if latest != nil {
		if dend := draft.Parts[len(draft.Parts)-1].Seq; dend < latest.LastSeq {
			return bad("anchor_not_reached", latest.LastSeq)
		}
		isL := base != nil && base.ID == latest.SetID && len(base.Parts) == len(latest.Parts)
		for i := 0; isL && i < len(base.Parts); i++ {
			isL = base.Parts[i].Digest == latest.Parts[i]
		}
		if d, ok := known[latest.LastSeq]; !isL && ok && d != latest.HeadDigest {
			return bad("anchor_mismatch", latest.LastSeq)
		}
	}

	for _, j := range ctx.Journal {
		if j.Kind != "revocation" {
			continue
		}
		q, _ := strconv.ParseInt(j.Ref, 10, 64)
		if q > end {
			return bad("journal_ahead", q)
		}
		if d, ok := known[q]; ok && d != jrevs[q] {
			return bad("journal_mismatch", q)
		}
	}
	for _, j := range ctx.Journal {
		if j.Kind != "checkpoint" {
			continue
		}
		if d, ok := bpd[j.Ref]; ok && d != jparts[j.Ref] {
			return bad("journal_mismatch", j.Ref)
		}
	}
	if ctx.Me != "" {
		if base != nil {
			for _, p := range base.Parts {
				ref := base.ID + "/" + strconv.Itoa(p.Part.Part)
				if _, in := jparts[ref]; slices.Contains(p.Signers, ctx.Me) && p.Seq >= ctx.JournalStart && !in {
					return bad("journal_missing", ref)
				}
			}
		}
		for _, r := range source {
			if _, in := jrevs[r.Seq]; slices.Contains(r.Signers, ctx.Me) && r.Seq >= ctx.JournalStart && !in {
				return bad("journal_missing", r.Seq)
			}
		}
	}

	cs := map[string]bool{}
	for _, k := range cur.CatalogSigners {
		cs[k] = true
	}
	lastOK := baseEnd
	for _, r := range source {
		if r.TrustRoot {
			lastOK = r.Seq
			continue
		}
		for _, k := range r.Signers {
			if cs[k] {
				lastOK = r.Seq
				break
			}
		}
	}
	for _, r := range source {
		if r.Seq > lastOK {
			res.Tail = append(res.Tail, r.Seq)
		}
	}
	return res, nil
}

// Stored is a neighbour of an envelope in the server's revocation history (VerifyHistorical).
type Stored struct {
	Seq           int64
	Digest        string // the stored revocation's object digest (predecessor)
	PrevDigest    string // the stored revocation's prev_digest (successor)
	PolicyVersion int    // recorded policy version; 0 = recovered
}

// HistoricalResult says whether an envelope accepted by VerifyHistorical still needs the review: true when nothing
// is stored after it (end of history).
type HistoricalResult struct{ Review bool }

// VerifyHistorical is the server's historical import of one envelope from mmp-sign export-history (change list v2.16
// N41, HLD R193), a path separate from live imports. Accepted if the predecessor is stored and linked (no_predecessor,
// fork_prev), the stored successor links to it (fork_next), an anchor at its seq agrees (anchor_mismatch), and the
// C2 rule holds under some policy version from the predecessor's record to the successor's (source_sig; a recovered
// neighbour widens the range to the chain's start or end). It is then stored with no policy record, like a
// device-recovered revocation.
func VerifyHistorical(policies []Policy, prev, next *Stored, r SourceRev) (HistoricalResult, error) {
	bad := func(reason string, at any) (HistoricalResult, error) {
		return HistoricalResult{}, &SourceError{reason, at}
	}
	pol := map[int]Policy{}
	for i, p := range policies {
		if p.Version != i+1 || !p.TrustRootSigned {
			return bad("chain", p.Version)
		}
		pol[p.Version] = p
	}
	if r.Seq == 1 {
		if r.PrevDigest != "" {
			return bad("fork_prev", int64(1))
		}
	} else {
		if prev == nil || prev.Seq != r.Seq-1 {
			return bad("no_predecessor", r.Seq-1)
		}
		if prev.Digest != r.PrevDigest {
			return bad("fork_prev", r.Seq)
		}
	}
	if next != nil && (next.Seq != r.Seq+1 || next.PrevDigest != r.Digest) {
		return bad("fork_next", r.Seq)
	}
	for _, p := range policies {
		if a := p.Anchor; a != nil && a.LastSeq == r.Seq && a.HeadDigest != r.Digest {
			return bad("anchor_mismatch", r.Seq)
		}
	}
	lo, hi := 1, len(policies)
	if prev != nil && prev.PolicyVersion != 0 {
		lo = prev.PolicyVersion
	}
	if next != nil && next.PolicyVersion != 0 {
		hi = next.PolicyVersion
	}
	fits := false
	for v := lo; v <= hi && !fits; v++ {
		fits = signedBy(r.Signers, r.TrustRoot, r.Items, false, pol[v])
	}
	if !fits {
		return bad("source_sig", r.Seq)
	}
	return HistoricalResult{Review: next == nil}, nil
}

// anchored reports whether something independent vouches for the baseline (N31).
// The journal route counts only for a baseline with an import record (N35): it was checked under that policy.
func anchored(base *Baseline, policies []Policy, cur Policy, jparts map[string]string, journalOK bool) bool {
	last := base.Parts[len(base.Parts)-1]
	for _, p := range policies {
		a := p.Anchor
		if a == nil || a.SetID != base.ID || a.LastSeq != last.Seq ||
			a.HeadDigest != last.HeadDigest || len(a.Parts) != len(base.Parts) {
			continue
		}
		same := true
		for i, d := range a.Parts {
			same = same && d == base.Parts[i].Digest
		}
		if same {
			return true
		}
	}
	allCur, allJournal := true, true
	for _, p := range base.Parts {
		allCur = allCur && signedBy(p.Signers, p.TrustRoot, p.Items, true, cur)
		d, ok := jparts[base.ID+"/"+strconv.Itoa(p.Part.Part)]
		allJournal = allJournal && ok && d == p.Digest
	}
	return allCur || (journalOK && allJournal)
}
