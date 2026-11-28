// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package revocation

import (
	"slices"
	"strconv"
)

// Ordinary is one stored ordinary revocation as an ordinary revocation draft presents it (LLD Server 6.1 step 5):
// seq, object digest, prev_digest ("" for seq 1) and the keys whose signatures verify on it.
type Ordinary struct {
	Seq        int64
	Digest     string
	PrevDigest string
	Signers    []string
}

// CheckOrdinary is what mmp-sign checks before it signs an ordinary revocation (LLD Server 6.1, "mmp-sign journal";
// HLD R181, R186). history is every stored ordinary revocation from seq 1, in order (slice 2a has no checkpoint sets,
// so the history always starts at 1); draft is the revocation to sign, with its object digest. In order:
//
//  1. the journal's own hash chain (journal_corrupt) and the key store copy of its head (journal_rolled_back, unless
//     ctx.RestoreConfirmed);
//  2. the history is contiguous from 1 (gap) and linked by prev_digest (fork);
//  3. the draft is the next seq and links to the newest history digest, or null for seq 1 (draft_chain);
//  4. nothing in the journal lies above the draft, and the journal holds no other object at the draft's seq
//     (journal_ahead): this signer never signs two revocations at one seq; the same draft again (the next key of an
//     M-of-N round, a retry) passes;
//  5. every journal entry at or below the history's end has the history's digest (journal_mismatch);
//  6. every history revocation from ctx.JournalStart on that carries ctx.Me's signature is in the journal
//     (journal_missing).
//
// Errors are *SourceError with the reasons of VerifySource.
func CheckOrdinary(history []Ordinary, draft Doc, ctx SignContext) error {
	bad := func(r string, at any) error { return &SourceError{r, at} }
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
	known := map[int64]string{}
	head := ""
	for i, r := range history {
		if r.Seq != int64(i+1) {
			return bad("gap", r.Seq)
		}
		if r.PrevDigest != head {
			return bad("fork", r.Seq)
		}
		known[r.Seq] = r.Digest
		head = r.Digest
	}
	end := int64(len(history))
	if draft.Checkpoint || draft.Seq != end+1 || draft.PrevDigest != head {
		return bad("draft_chain", draft.Seq)
	}
	jrevs := map[int64]string{}
	for _, j := range ctx.Journal {
		if j.Kind != "revocation" {
			continue
		}
		q, err := strconv.ParseInt(j.Ref, 10, 64)
		if err != nil {
			return bad("journal_corrupt", j.Ref)
		}
		jrevs[q] = j.Digest
		switch d, ok := known[q]; {
		case q > draft.Seq || q == draft.Seq && j.Digest != draft.Digest:
			return bad("journal_ahead", q)
		case ok && d != j.Digest:
			return bad("journal_mismatch", q)
		}
	}
	if ctx.Me != "" {
		for _, r := range history {
			if _, in := jrevs[r.Seq]; slices.Contains(r.Signers, ctx.Me) && r.Seq >= ctx.JournalStart && !in {
				return bad("journal_missing", r.Seq)
			}
		}
	}
	return nil
}
