// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package revocation

import (
	"errors"
	"strconv"
	"testing"
)

func journalOf(entries ...[2]string) []JournalEntry { // {ref, digest}, kind revocation
	var out []JournalEntry
	prev := ""
	for _, e := range entries {
		h := JournalHash(prev, "revocation", e[0], e[1])
		out = append(out, JournalEntry{Kind: "revocation", Ref: e[0], Digest: e[1], Prev: prev, Hash: h})
		prev = h
	}
	return out
}

func histOf(n int, signer string) []Ordinary {
	var h []Ordinary
	prev := ""
	for i := 1; i <= n; i++ {
		d := "sha256:d" + strconv.Itoa(i)
		h = append(h, Ordinary{Seq: int64(i), Digest: d, PrevDigest: prev, Signers: []string{signer}})
		prev = d
	}
	return h
}

func reason(err error) string {
	var se *SourceError
	if errors.As(err, &se) {
		return se.Reason
	}
	if err != nil {
		return err.Error()
	}
	return ""
}

func TestCheckOrdinary(t *testing.T) {
	h := histOf(3, "me")
	draft := Doc{Seq: 4, PrevDigest: "sha256:d3", Digest: "sha256:d4"}
	full := journalOf([2]string{"1", "sha256:d1"}, [2]string{"2", "sha256:d2"}, [2]string{"3", "sha256:d3"})
	cases := []struct {
		name    string
		history []Ordinary
		draft   Doc
		ctx     SignContext
		want    string
	}{
		{"ok", h, draft, SignContext{Journal: full, Me: "me", JournalStart: 1}, ""},
		{"first ever", nil, Doc{Seq: 1, Digest: "sha256:d1"}, SignContext{Me: "me", JournalStart: 1}, ""},
		{"same draft again (M of N)", h, draft, SignContext{Journal: append(append([]JournalEntry{}, full...),
			journalOf([2]string{"1", "sha256:d1"}, [2]string{"2", "sha256:d2"}, [2]string{"3", "sha256:d3"}, [2]string{"4", "sha256:d4"})[3]),
			Me: "me", JournalStart: 1}, ""},
		{"other signer's history, journal starts later", h, draft, SignContext{Me: "me", JournalStart: 4}, ""},
		{"not mine", histOf(3, "other"), draft, SignContext{Me: "me", JournalStart: 1}, ""},
		{"gap", []Ordinary{h[0], h[2]}, draft, SignContext{}, "gap"},
		{"fork in history", []Ordinary{h[0], {Seq: 2, Digest: "x", PrevDigest: "sha256:zz"}}, draft, SignContext{}, "fork"},
		{"draft seq", h, Doc{Seq: 5, PrevDigest: "sha256:d3"}, SignContext{}, "draft_chain"},
		{"draft prev", h, Doc{Seq: 4, PrevDigest: "sha256:d2"}, SignContext{}, "draft_chain"},
		{"first with prev", nil, Doc{Seq: 1, PrevDigest: "sha256:d0"}, SignContext{}, "draft_chain"},
		{"checkpoint", h, Doc{Seq: 4, PrevDigest: "sha256:d3", Checkpoint: true}, SignContext{}, "draft_chain"},
		{"journal corrupt", h, draft, SignContext{Journal: []JournalEntry{{Kind: "revocation", Ref: "1", Digest: "sha256:d1", Hash: "x"}}}, "journal_corrupt"},
		{"journal ahead", h, draft, SignContext{Journal: journalOf([2]string{"5", "sha256:d5"})}, "journal_ahead"},
		{"other object at the draft's seq", h, draft, SignContext{Journal: journalOf([2]string{"4", "sha256:other"})}, "journal_ahead"},
		{"journal mismatch", h, draft, SignContext{Journal: journalOf([2]string{"2", "sha256:evil"})}, "journal_mismatch"},
		{"journal missing", h, draft, SignContext{Journal: full[:2], Me: "me", JournalStart: 1}, "journal_missing"},
		{"rolled back", h, draft, SignContext{Journal: full[:2], Keystore: &KeystoreHead{Count: 3, Head: full[2].Hash}}, "journal_rolled_back"},
		{"ends elsewhere", h, draft, SignContext{Journal: full, Keystore: &KeystoreHead{Count: 2, Head: "x"}}, "journal_rolled_back"},
		{"restore confirmed", h, draft, SignContext{Journal: full[:2], Keystore: &KeystoreHead{Count: 3, Head: full[2].Hash}, RestoreConfirmed: true}, ""},
		{"key store behind is fine", h, draft, SignContext{Journal: full, Keystore: &KeystoreHead{Count: 2, Head: full[1].Hash}}, ""},
	}
	for _, c := range cases {
		if got := reason(CheckOrdinary(c.history, c.draft, c.ctx)); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// WithOtherKinds appends journal entries of the kinds the revocation checks must ignore (N157), chained on.
func WithOtherKinds(j []JournalEntry) []JournalEntry {
	out := append([]JournalEntry{}, j...)
	prev := ""
	if n := len(out); n > 0 {
		prev = out[n-1].Hash
	}
	for _, e := range [][3]string{{"policy", "2", "sha256:p2"}, {"task", "lab.x@1.0.0", "sha256:t"}, {"catalog", "3", "sha256:c3"},
		{"baseline", "2", "sha256:b2"}, {"confirm", "keystore_missing@1763740000", "sha256:k"}} {
		h := JournalHash(prev, e[0], e[1], e[2])
		out = append(out, JournalEntry{Kind: e[0], Ref: e[1], Digest: e[2], Prev: prev, Hash: h})
		prev = h
	}
	return out
}

func TestCheckOrdinaryIgnoresOtherKinds(t *testing.T) {
	h := histOf(3, "me")
	draft := Doc{Seq: 4, PrevDigest: "sha256:d3", Digest: "sha256:d4"}
	full := journalOf([2]string{"1", "sha256:d1"}, [2]string{"2", "sha256:d2"}, [2]string{"3", "sha256:d3"})
	mixed := WithOtherKinds(full)
	if err := CheckOrdinary(h, draft, SignContext{Journal: mixed, Me: "me", JournalStart: 1,
		Keystore: &KeystoreHead{Count: len(mixed), Head: mixed[len(mixed)-1].Hash}}); err != nil {
		t.Fatal(err)
	}
	// The hash chain still covers the other kinds: editing one is journal_corrupt.
	mixed[4].Ref = "999"
	if r := reason(CheckOrdinary(h, draft, SignContext{Journal: mixed})); r != "journal_corrupt" {
		t.Fatal(r)
	}
	// A missing revocation is still found among them.
	if r := reason(CheckOrdinary(h, draft, SignContext{Journal: WithOtherKinds(full[:2]), Me: "me", JournalStart: 1})); r != "journal_missing" {
		t.Fatal(r)
	}
}
