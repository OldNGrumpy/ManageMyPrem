// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package signjournal

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zalando/go-keyring"

	"mmp/common/revocation"
)

const inst = "01928f3e-0000-7000-8000-0000000000aa"

func reason(err error) string {
	var se *revocation.SourceError
	if errors.As(err, &se) {
		return se.Reason
	}
	if err != nil {
		return err.Error()
	}
	return ""
}

func TestJournal(t *testing.T) {
	dir := t.TempDir()
	ks := File{Path: filepath.Join(t.TempDir(), "keystore.json")}
	j, err := Open(filepath.Join(dir, inst), inst, ks)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.Append("revocation", "1", "sha256:d1", []byte(`{"env":1}`), 1); err != nil {
		t.Fatal(err)
	}
	j.Append("revocation", "2", "sha256:d2", []byte(`{"env":2}`), 2)
	j.Append("revocation", "2", "sha256:d2", []byte(`{"env":2}`), 2) // same object: one entry
	j, err = Open(filepath.Join(dir, inst), inst, ks)
	if err != nil {
		t.Fatal(err)
	}
	if len(j.Entries) != 2 || j.Start != 1 {
		t.Fatalf("%d entries, start %d", len(j.Entries), j.Start)
	}
	hist, err := j.History()
	if err != nil || len(hist) != 2 || string(hist[1]) != `{"env":2}` {
		t.Fatal(err, hist)
	}
	history := []revocation.Ordinary{{Seq: 1, Digest: "sha256:d1", Signers: []string{"me"}}, {Seq: 2, Digest: "sha256:d2", PrevDigest: "sha256:d1", Signers: []string{"me"}}}
	draft := revocation.Doc{Seq: 3, PrevDigest: "sha256:d2", Digest: "sha256:d3"}
	ctx, err := j.Context("me", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := revocation.CheckOrdinary(history, draft, ctx); err != nil {
		t.Fatal(err)
	}

	// The journal is cut short (restored from an old backup): the key store copy catches it.
	b, _ := os.ReadFile(filepath.Join(dir, inst, "journal.jsonl"))
	os.WriteFile(filepath.Join(dir, inst, "journal.jsonl"), b[:len(b)/2+1][:indexNL(b)+1], 0o600)
	j, _ = Open(filepath.Join(dir, inst), inst, ks)
	ctx, _ = j.Context("me", false)
	if r := reason(revocation.CheckOrdinary(history, draft, ctx)); r != "journal_rolled_back" {
		t.Fatalf("cut journal: %q", r)
	}
	// Confirmed restore: the remaining check is that the history's own signatures are journaled.
	ctx, _ = j.Context("me", true)
	if r := reason(revocation.CheckOrdinary(history, draft, ctx)); r != "journal_missing" {
		t.Fatalf("restored journal: %q", r)
	}
	// Another installation's journal is refused.
	if _, err := Open(filepath.Join(dir, inst), "01928f3e-0000-7000-8000-0000000000bb", ks); err == nil {
		t.Fatal("foreign journal opened")
	}
}

func indexNL(b []byte) int {
	for i, c := range b {
		if c == '\n' {
			return i
		}
	}
	return len(b) - 1
}

func TestOSKeystoreMock(t *testing.T) {
	keyring.MockInit()
	var ks Keystore = OS{}
	if h, err := ks.Get("journal/x"); err != nil || h != nil {
		t.Fatal(h, err)
	}
	if err := ks.Set("journal/x", revocation.KeystoreHead{Count: 2, Head: "abc"}); err != nil {
		t.Fatal(err)
	}
	if h, _ := ks.Get("journal/x"); h == nil || h.Count != 2 || h.Head != "abc" {
		t.Fatal(h)
	}
}

// N157 and N160: every object kind goes into one chain; a missing key store copy with a non-empty journal stops
// signing until confirmed, and the confirmation is journaled and recreates the copy.
func TestAllKindsAndKeystoreMissing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), inst)
	ksPath := filepath.Join(t.TempDir(), "keystore.json")
	ks := File{Path: ksPath}
	j, _ := Open(dir, inst, ks)
	for _, e := range [][2]string{{KindPolicy, "1"}, {KindBaseline, "1"}, {KindTask, "lab.x@1.0.0"}, {KindCatalog, "1"}} {
		if err := j.Append(e[0], e[1], "sha256:"+e[0], []byte("{}"), 0); err != nil {
			t.Fatal(err)
		}
	}
	if j.Start != 0 {
		t.Fatalf("start set by a non-revocation: %d", j.Start)
	}
	j.Append(KindRevocation, "1", "sha256:r1", []byte("{}"), 1)
	if got, err := j.Verify(false, false); err != nil || got != "" {
		t.Fatal(got, err)
	}
	if len(j.Entries) != 5 || j.Start != 1 {
		t.Fatalf("%d entries, start %d", len(j.Entries), j.Start)
	}

	// The key store copy is lost (new profile, wiped vault).
	os.Remove(ksPath)
	j, _ = Open(dir, inst, ks)
	if _, err := j.Verify(false, false); reason(err) != "keystore_missing" {
		t.Fatalf("missing copy: %v", err)
	}
	if _, err := j.Verify(true, false); reason(err) != "keystore_missing" {
		t.Fatal("the restore confirmation must not cover a missing copy")
	}
	got, err := j.Verify(false, true)
	if err != nil || got != ConfirmKeystoreMissing {
		t.Fatal(got, err)
	}
	if err := j.Confirm(got, 1763740000); err != nil {
		t.Fatal(err)
	}
	j, _ = Open(dir, inst, ks)
	last := j.Entries[len(j.Entries)-1]
	if last.Kind != KindConfirm || last.Ref != "keystore_missing@1763740000" || last.Digest != "sha256:"+j.Entries[len(j.Entries)-2].Hash {
		t.Fatalf("confirmation entry: %+v", last)
	}
	if got, err := j.Verify(false, false); err != nil || got != "" {
		t.Fatal("copy not recreated:", got, err)
	}
	if h, _ := j.History(); len(h) != 1 {
		t.Fatalf("history holds %d envelopes, want only the revocation", len(h))
	}

	// Cut short: journal_rolled_back until the restore is confirmed.
	b, _ := os.ReadFile(filepath.Join(dir, "journal.jsonl"))
	os.WriteFile(filepath.Join(dir, "journal.jsonl"), b[:indexNL(b)+1], 0o600)
	j, _ = Open(dir, inst, ks)
	if _, err := j.Verify(false, true); reason(err) != "journal_rolled_back" {
		t.Fatal(err)
	}
	if got, err := j.Verify(true, false); err != nil || got != ConfirmRestore {
		t.Fatal(got, err)
	}
	// An edited entry of any kind breaks the chain.
	j.Entries[0].Ref = "2"
	if _, err := j.Verify(true, true); reason(err) != "journal_corrupt" {
		t.Fatal(err)
	}
}

// N258: the key store copy's state (present, ahead, missing, mismatch) and the chain and envelope check.
func TestStateAndChain(t *testing.T) {
	dir := t.TempDir()
	ks := File{Path: filepath.Join(t.TempDir(), "ks.json")}
	j, err := Open(dir, inst, ks)
	if err != nil {
		t.Fatal(err)
	}
	if s := j.State(); s.State != "empty" {
		t.Fatalf("empty: %s", s)
	}
	dg := func(b []byte) (string, error) { return "sha256:" + string(b), nil }
	for i, d := range []string{"a", "b", "c"} {
		if err := j.Append(KindPolicy, fmt.Sprint(i+1), "sha256:"+d, []byte(d), 0); err != nil {
			t.Fatal(err)
		}
	}
	if s := j.State(); s.State != "present" || s.Entries != 3 {
		t.Fatalf("present: %s", s)
	}
	if p := j.CheckChain(dg); len(p) != 0 {
		t.Fatalf("chain: %v", p)
	}
	// An envelope replaced on disk, and a broken chain, are found.
	os.WriteFile(filepath.Join(dir, "envelopes", "000002.env"), []byte("x"), 0o600)
	j.Entries[2].Prev = "bad"
	if p := j.CheckChain(dg); len(p) != 2 {
		t.Fatalf("problems: %v", p)
	}
	j2, _ := Open(dir, inst, ks)
	// A copy behind the journal (a run that stopped before the store): ahead.
	ks.Set(j2.Account(), revocation.KeystoreHead{Count: 2, Head: j2.Entries[1].Hash})
	if s := j2.State(); s.State != "ahead" {
		t.Fatalf("ahead: %s", s)
	}
	ks.Set(j2.Account(), revocation.KeystoreHead{Count: 3, Head: "other"})
	if s := j2.State(); s.State != "mismatch" {
		t.Fatalf("mismatch: %s", s)
	}
	ks.Set(j2.Account(), revocation.KeystoreHead{Count: 5, Head: "x"})
	if s := j2.State(); s.State != "mismatch" {
		t.Fatalf("copy longer than the journal: %s", s)
	}
	os.Remove(ks.Path)
	if s := j2.State(); s.State != "missing" || !strings.Contains(s.String(), "no copy") {
		t.Fatalf("missing: %s", s)
	}
}
