// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package signjournal is mmp-sign's local journal (LLD Server 6.1 "mmp-sign journal"; HLD R181, R185, R186): an
// append-only record of every object this signer signs (N157, decided 21 Nov: POLICY, BASELINE, TASK,
// CATALOG and REVOCATION; checkpoint parts from slice 5) and of the signer's confirmations, chained by SHA-256
// (revocation.JournalHash), with the full signed envelope next to each entry and the first seq the journal covers. A
// second copy of the entry count and last hash lives in the OS key store (Keystore), so a journal cut short is
// detected (journal_rolled_back) unless the signer confirms a restore.
//
// On disk, one directory per installation:
//
//	journal.jsonl            one line per entry: {"kind","ref","digest","prev","hash"}
//	start.json               {"installation_id","start_seq"}
//	envelopes/NNNNNN.env     the envelope of entry NNNNNN (1-based), at most 1 MiB; none for a confirmation
//
// Entry kinds and refs: revocation <seq>, checkpoint <set>/<part> (slice 5), policy <policy_version>, baseline
// <baseline_version>, task <task_id>@<version>, catalog <generation>, and confirm <what>@<unix time> with digest
// "sha256:" + the journal head hash it confirms (what = restore or keystore_missing). The revocation checks
// (revocation.CheckOrdinary, VerifySource) read only revocation and checkpoint entries; the hash chain covers all.
package signjournal

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"mmp/common/revocation"
)

// Entry kinds.
const (
	KindRevocation = "revocation"
	KindCheckpoint = "checkpoint"
	KindPolicy     = "policy"
	KindBaseline   = "baseline"
	KindTask       = "task"
	KindCatalog    = "catalog"
	KindConfigItem = "config_item"
	KindConfirm    = "confirm"
)

// Confirmations the signer can give (mmp-sign sign --confirm-restore, --confirm-keystore-missing).
const (
	ConfirmRestore         = "restore"
	ConfirmKeystoreMissing = "keystore_missing"
)

type line struct {
	Kind   string `json:"kind"`
	Ref    string `json:"ref"`
	Digest string `json:"digest"`
	Prev   string `json:"prev"`
	Hash   string `json:"hash"`
}

type start struct {
	InstallationID string `json:"installation_id"`
	StartSeq       int64  `json:"start_seq"`
}

// Journal is one installation's journal.
type Journal struct {
	Dir            string
	InstallationID string
	Entries        []revocation.JournalEntry
	Start          int64 // first seq covered; 0 before the first entry
	Keystore       Keystore
}

// Open loads (or prepares) the journal in dir.
func Open(dir, installation string, ks Keystore) (*Journal, error) {
	j := &Journal{Dir: dir, InstallationID: installation, Keystore: ks}
	if err := os.MkdirAll(filepath.Join(dir, "envelopes"), 0o700); err != nil {
		return nil, err
	}
	if b, err := os.ReadFile(filepath.Join(dir, "start.json")); err == nil {
		var s start
		if err := json.Unmarshal(b, &s); err != nil {
			return nil, fmt.Errorf("journal start: %w", err)
		}
		if s.InstallationID != installation {
			return nil, fmt.Errorf("journal in %s belongs to installation %s", dir, s.InstallationID)
		}
		j.Start = s.StartSeq
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := os.Open(filepath.Join(dir, "journal.jsonl"))
	if errors.Is(err, os.ErrNotExist) {
		return j, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		var l line
		if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
			return nil, fmt.Errorf("journal line %d: %w", n, err)
		}
		j.Entries = append(j.Entries, revocation.JournalEntry{Kind: l.Kind, Ref: l.Ref, Digest: l.Digest, Prev: l.Prev, Hash: l.Hash})
	}
	return j, sc.Err()
}

// Account is the key store account name of this journal.
func (j *Journal) Account() string { return "journal/" + j.InstallationID }

// Context is the revocation.SignContext for signing with key me: the journal, its start, and the key store copy.
func (j *Journal) Context(me string, restoreConfirmed bool) (revocation.SignContext, error) {
	ctx := revocation.SignContext{Journal: j.Entries, Me: me, JournalStart: j.Start, RestoreConfirmed: restoreConfirmed}
	if j.Start == 0 {
		ctx.JournalStart = 1 << 62 // nothing signed by this journal yet: no own signature is expected in the history
	}
	if j.Keystore != nil {
		h, err := j.Keystore.Get(j.Account())
		if err != nil {
			return ctx, fmt.Errorf("key store (%s): %w", j.Keystore.Name(), err)
		}
		ctx.Keystore = h
	}
	return ctx, nil
}

// Has reports whether the journal holds this object.
func (j *Journal) Has(kind, ref, digest string) bool {
	for _, e := range j.Entries {
		if e.Kind == kind && e.Ref == ref && e.Digest == digest {
			return true
		}
	}
	return false
}

// Append records a signed object with its envelope (nothing is appended for an object already in the journal) and
// updates the key store copy of the head. For a revocation, seq is the seq it covers, which becomes the journal's
// start when it is the first revocation journaled (other kinds pass 0). Order: envelope file, start, journal line (fsynced), key store.
func (j *Journal) Append(kind, ref, digest string, env []byte, seq int64) error {
	if len(env) > 1<<20 {
		return errors.New("journal: envelope larger than 1 MiB")
	}
	if strings.ContainsAny(kind+ref+digest, "\n|") {
		return errors.New("journal: bad entry")
	}
	if !j.Has(kind, ref, digest) {
		prev := ""
		if n := len(j.Entries); n > 0 {
			prev = j.Entries[n-1].Hash
		}
		e := revocation.JournalEntry{Kind: kind, Ref: ref, Digest: digest, Prev: prev, Hash: revocation.JournalHash(prev, kind, ref, digest)}
		idx := len(j.Entries) + 1
		if env != nil {
			if err := writeSync(filepath.Join(j.Dir, "envelopes", fmt.Sprintf("%06d.env", idx)), env, os.O_WRONLY|os.O_CREATE|os.O_TRUNC); err != nil {
				return err
			}
		}
		if j.Start == 0 && kind == KindRevocation {
			b, _ := json.Marshal(start{InstallationID: j.InstallationID, StartSeq: seq})
			if err := writeSync(filepath.Join(j.Dir, "start.json"), b, os.O_WRONLY|os.O_CREATE|os.O_TRUNC); err != nil {
				return err
			}
			j.Start = seq
		}
		b, _ := json.Marshal(line{e.Kind, e.Ref, e.Digest, e.Prev, e.Hash})
		if err := writeSync(filepath.Join(j.Dir, "journal.jsonl"), append(b, '\n'), os.O_WRONLY|os.O_CREATE|os.O_APPEND); err != nil {
			return err
		}
		j.Entries = append(j.Entries, e)
	}
	return j.SyncKeystore()
}

// SyncKeystore writes the journal's count and head to the key store (also after a confirmed restore).
func (j *Journal) SyncKeystore() error {
	if j.Keystore == nil || len(j.Entries) == 0 {
		return nil
	}
	h := revocation.KeystoreHead{Count: len(j.Entries), Head: j.Entries[len(j.Entries)-1].Hash}
	if err := j.Keystore.Set(j.Account(), h); err != nil {
		return fmt.Errorf("key store (%s): %w", j.Keystore.Name(), err)
	}
	return nil
}

func writeSync(path string, b []byte, flag int) error {
	f, err := os.OpenFile(path, flag, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// History returns the envelopes of the journal's revocations in journal order (mmp-sign export-history, HLD R185).
func (j *Journal) History() ([][]byte, error) {
	var out [][]byte
	for i, e := range j.Entries {
		if e.Kind != "revocation" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(j.Dir, "envelopes", fmt.Sprintf("%06d.env", i+1)))
		if err != nil {
			return nil, fmt.Errorf("journal entry %d (seq %s): %w", i+1, e.Ref, err)
		}
		out = append(out, b)
	}
	return out, nil
}

// Verify runs the checks before any signature (HLD R186; N160, decided 21 Nov): the hash chain
// (journal_corrupt); a key store copy that is missing while the journal has entries (keystore_missing) or a journal
// shorter than the copy or ending elsewhere (journal_rolled_back). The last two pass only when the signer confirms
// (confirmKeystoreMissing, confirmRestore); Verify then returns what was confirmed, for Confirm to record.
func (j *Journal) Verify(confirmRestore, confirmKeystoreMissing bool) (string, error) {
	prev := ""
	for i, e := range j.Entries {
		if e.Prev != prev || e.Hash != revocation.JournalHash(prev, e.Kind, e.Ref, e.Digest) {
			return "", &revocation.SourceError{Reason: "journal_corrupt", At: i}
		}
		prev = e.Hash
	}
	if j.Keystore == nil {
		return "", nil
	}
	h, err := j.Keystore.Get(j.Account())
	if err != nil {
		return "", fmt.Errorf("key store (%s): %w", j.Keystore.Name(), err)
	}
	switch {
	case h == nil && len(j.Entries) > 0:
		if !confirmKeystoreMissing {
			return "", &revocation.SourceError{Reason: "keystore_missing", At: len(j.Entries)}
		}
		return ConfirmKeystoreMissing, nil
	case h != nil && (len(j.Entries) < h.Count || h.Count > 0 && j.Entries[h.Count-1].Hash != h.Head):
		if !confirmRestore {
			return "", &revocation.SourceError{Reason: "journal_rolled_back", At: len(j.Entries)}
		}
		return ConfirmRestore, nil
	}
	return "", nil
}

// Confirm records a confirmation (ConfirmRestore, ConfirmKeystoreMissing) in the journal and rewrites the key store
// copy from the journal.
func (j *Journal) Confirm(what string, now int64) error {
	head := strings.Repeat("0", 64)
	if n := len(j.Entries); n > 0 {
		head = j.Entries[n-1].Hash
	}
	return j.Append(KindConfirm, what+"@"+strconv.FormatInt(now, 10), "sha256:"+head, nil, 0)
}

// KeystoreState is the state of the key store copy of the journal head (N258): present (it matches the journal),
// missing (the journal has entries, the store has no copy), mismatch (the copy names a count or head the journal
// doesn't have at that position: a cut or replaced journal, or a copy from elsewhere), ahead (the journal has
// entries after the copy: an mmp-sign run that stopped between the journal and the store), empty (no journal entries
// and no copy), or error.
type KeystoreState struct {
	State   string
	Entries int
	Copy    *revocation.KeystoreHead
	Err     error
}

func (s KeystoreState) String() string {
	switch {
	case s.Err != nil:
		return fmt.Sprintf("error (%v)", s.Err)
	case s.Copy != nil:
		return fmt.Sprintf("%s (journal %d entries, copy %d entries head %.12s…)", s.State, s.Entries, s.Copy.Count, s.Copy.Head)
	}
	return fmt.Sprintf("%s (journal %d entries, no copy)", s.State, s.Entries)
}

// State reads the key store copy and compares it with the journal, without changing either.
func (j *Journal) State() KeystoreState {
	st := KeystoreState{Entries: len(j.Entries)}
	if j.Keystore == nil {
		st.State = "none"
		return st
	}
	h, err := j.Keystore.Get(j.Account())
	if err != nil {
		st.State, st.Err = "error", err
		return st
	}
	st.Copy = h
	switch {
	case h == nil && len(j.Entries) == 0:
		st.State = "empty"
	case h == nil:
		st.State = "missing"
	case h.Count > len(j.Entries) || h.Count > 0 && j.Entries[h.Count-1].Hash != h.Head || h.Count == 0 && len(j.Entries) > 0:
		st.State = "mismatch"
	case h.Count < len(j.Entries):
		st.State = "ahead"
	default:
		st.State = "present"
	}
	return st
}

// CheckChain verifies the hash chain and that every revocation or checkpoint entry's envelope file is there and has
// the entry's digest (mmp-sign journal verify, N258). It returns the problems found.
func (j *Journal) CheckChain(digest func([]byte) (string, error)) []string {
	var out []string
	prev := ""
	for i, e := range j.Entries {
		if e.Prev != prev || e.Hash != revocation.JournalHash(prev, e.Kind, e.Ref, e.Digest) {
			out = append(out, fmt.Sprintf("entry %d (%s %s): hash chain broken", i+1, e.Kind, e.Ref))
		}
		prev = e.Hash
		if e.Kind == KindConfirm {
			continue
		}
		b, err := os.ReadFile(filepath.Join(j.Dir, "envelopes", fmt.Sprintf("%06d.env", i+1)))
		if err != nil {
			out = append(out, fmt.Sprintf("entry %d (%s %s): envelope missing", i+1, e.Kind, e.Ref))
			continue
		}
		if d, err := digest(b); err != nil || d != e.Digest {
			out = append(out, fmt.Sprintf("entry %d (%s %s): envelope digest %s, journal says %s (%v)", i+1, e.Kind, e.Ref, d, e.Digest, err))
		}
	}
	return out
}
