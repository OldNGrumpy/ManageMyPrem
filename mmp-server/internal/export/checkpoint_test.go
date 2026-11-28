// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package export_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"mmp/common/devtrust"
	"mmp/common/draft"
	"mmp/common/envelope"
	"mmp/common/payload"
	"mmp/common/refusal"
	"mmp/common/signer"
	"mmp/server/internal/export"
	"mmp/server/internal/fixture"
	"mmp/server/internal/publish"
	"mmp/server/internal/revstore"
)

type rig struct {
	t    *testing.T
	f    *fixture.Fixture
	x    *export.Exporter
	ctx  context.Context
	pins []string
}

func (r *rig) sign(d *draft.Draft, keys ...ed25519.PrivateKey) []byte {
	r.t.Helper()
	c, err := draft.Check(d, r.f.Installation, r.pins)
	if err != nil {
		r.t.Fatal(err)
	}
	for _, k := range keys {
		if err := c.Sign(signer.Ed25519(k)); err != nil {
			r.t.Fatal(err)
		}
	}
	if !c.Complete() {
		r.t.Fatalf("incomplete: %s", c.Rule.Status(c.Valid))
	}
	env, _ := d.EnvelopeJSON()
	return env
}

func (r *rig) imp(env []byte) (refusal.Code, string) {
	res, err := r.f.Importer.Import(r.ctx, env, "test")
	var re *publish.RefusedError
	switch {
	case errors.As(err, &re):
		return re.Code, re.Err.Error()
	case err != nil:
		r.t.Fatal(err)
	}
	return refusal.OK, res.Version
}

func (r *rig) revoke(items ...payload.RevItem) string {
	r.t.Helper()
	d, err := r.x.Revocation(r.ctx, items, "test")
	if err != nil {
		r.t.Fatal(err)
	}
	if code, msg := r.imp(r.sign(d, r.f.Keys.CatalogKey())); code != refusal.OK {
		r.t.Fatal(code, msg)
	}
	dg, _ := d.Digest()
	return dg
}

func (r *rig) checkpoint(keys ...ed25519.PrivateKey) [][]byte {
	r.t.Helper()
	ds, err := r.x.Checkpoint(r.ctx, "test")
	if err != nil {
		r.t.Fatal(err)
	}
	if len(keys) == 0 {
		keys = []ed25519.PrivateKey{r.f.Keys.CatalogKey()}
	}
	var out [][]byte
	for _, d := range ds {
		out = append(out, r.sign(d, keys...))
	}
	return out
}

// seqs is what /v1/work delivers a device holding held: "c<seq>" for a part, "r<seq>" for an ordinary revocation.
func (r *rig) seqs(held int64) string {
	r.t.Helper()
	envs, err := revstore.Delivery(r.ctx, r.f.DB, held, 0)
	if err != nil {
		r.t.Fatal(err)
	}
	var out []string
	for _, e := range envs {
		o, _, _ := envelope.Open(e, r.f.Installation)
		var p payload.Revocation
		o.Decode(&p)
		k := "r"
		if p.Checkpoint {
			k = "c"
		}
		out = append(out, k+strconv.FormatInt(p.RevocationSeq, 10))
	}
	return strings.Join(out, " ")
}

// Slice 8: checkpoint export, signing (mmp-sign's checks), import with the set checks, and delivery (Server 5.5,
// 6.1 step 5): single and multi-part sets, the prefix rule, a set that fails stays undelivered.
func TestCheckpoints(t *testing.T) {
	f := fixture.New(t)
	r := &rig{t: t, f: f, x: &export.Exporter{DB: f.DB, InstallationID: f.Installation, Now: time.Now}, ctx: context.Background(),
		pins: []string{f.Keys.RootKeyID()}}
	if _, err := r.x.Checkpoint(r.ctx, "x"); err == nil {
		t.Fatal("checkpoint with no revocations")
	}
	r.revoke(payload.RevItem{Kind: "task_digest", Ref: f.Tasks["lab.uptime"]})
	r.revoke(payload.RevItem{Kind: "task_id", Ref: "lab.a"}, payload.RevItem{Kind: "task_id", Ref: "lab.b"})
	if got := r.seqs(0); got != "r1 r2" {
		t.Fatalf("before any set: %q", got)
	}
	set1 := r.checkpoint()
	if len(set1) != 1 {
		t.Fatalf("%d parts", len(set1))
	}
	if code, msg := r.imp(set1[0]); code != refusal.OK || !strings.Contains(msg, "newest") {
		t.Fatal(code, msg)
	}
	if code, _ := r.imp(set1[0]); code != refusal.VersionRollback {
		t.Fatalf("part again: %s", code)
	}
	r.revoke(payload.RevItem{Kind: "task_id", Ref: "lab.c"})
	for held, want := range map[int64]string{0: "c2 r3", 1: "c2 r3", 2: "r3", 3: ""} {
		if got := r.seqs(held); got != want {
			t.Fatalf("held %d: %q, want %q", held, got, want)
		}
	}
	// A multi-part set over baseline 1 (each chunk its own part), imported part by part: incomplete sets aren't
	// delivered; the device resumes at the next part.
	old := export.PartBudget
	export.PartBudget = 1
	set2 := r.checkpoint()
	export.PartBudget = old
	if len(set2) != 2 {
		t.Fatalf("set 2: %d parts", len(set2))
	}
	if code, msg := r.imp(set2[0]); code != refusal.OK || !strings.Contains(msg, "incomplete") {
		t.Fatal(code, msg)
	}
	if got := r.seqs(0); got != "c2 r3" {
		t.Fatalf("incomplete set delivered: %q", got)
	}
	if code, msg := r.imp(set2[1]); code != refusal.OK || !strings.Contains(msg, "newest") {
		t.Fatal(code, msg)
	}
	for held, want := range map[int64]string{0: "c2 c3", 2: "c3", 3: ""} {
		if got := r.seqs(held); got != want {
			t.Fatalf("set 2, held %d: %q, want %q", held, got, want)
		}
	}
	// A forged set that drops lab.b (prefix_missing) signed by the catalog key: mmp-sign refuses the draft, and the
	// server refuses it at import; set 2 stays the newest.
	r.revoke(payload.RevItem{Kind: "task_id", Ref: "lab.d"})
	ds, _ := r.x.Checkpoint(r.ctx, "test")
	pb, _ := ds[0].PayloadBytes()
	var p payload.Revocation
	canonDecode(pb, &p)
	p.Items = []payload.RevItem{{Kind: "task_digest", Ref: f.Tasks["lab.uptime"]}, {Kind: "task_id", Ref: "lab.a"}, {Kind: "task_id", Ref: "lab.c"}, {Kind: "task_id", Ref: "lab.d"}}
	forged, _ := draft.New("REVOCATION", f.Installation, p, ds[0].Context)
	forged.Context.Set[0], _ = forged.PayloadBytes()
	if _, err := draft.Check(forged, f.Installation, r.pins); err == nil || !strings.Contains(err.Error(), "prefix_missing") {
		t.Fatalf("mmp-sign accepted a set that drops an item: %v", err)
	}
	fenv, _ := devtrust.Sign("REVOCATION", f.Installation, p, f.Keys.CatalogKey())
	if code, msg := r.imp(fenv); code == refusal.OK || !strings.Contains(msg, "prefix_missing") {
		t.Fatalf("import of a set that drops an item: %s %s", code, msg)
	}
	if got := r.seqs(0); got != "c2 c3 r4" {
		t.Fatalf("after the refused set: %q", got)
	}
	// A set signed by a stranger is refused by the signer rule.
	sp, _ := ds[0].PayloadBytes()
	canonDecode(sp, &p)
	stranger, _ := devtrust.New(f.Installation, "mmp.example.test")
	senv, _ := devtrust.Sign("REVOCATION", f.Installation, p, stranger.CatalogKey())
	if code, _ := r.imp(senv); code != refusal.SigThreshold {
		t.Fatalf("stranger's set: %s", code)
	}
}

// HLD R155, R184: removing the catalog signer exports a checkpoint set with the POLICY (anchored), signed by the
// key that remains; the removed key never counts, the POLICY imports only after the set, and the set then reaches a
// device that holds nothing (it can't verify the old signer's revocations under the new POLICY).
func TestSignerRemovalCheckpoint(t *testing.T) {
	f := fixture.New(t)
	r := &rig{t: t, f: f, x: &export.Exporter{DB: f.DB, InstallationID: f.Installation, Now: time.Now}, ctx: context.Background(),
		pins: []string{f.Keys.RootKeyID()}}
	r.revoke(payload.RevItem{Kind: "task_digest", Ref: f.Tasks["lab.uptime"]})
	// POLICY 2 adds signer B.
	_, kb, _ := ed25519.GenerateKey(nil)
	sb := signer.Ed25519(kb)
	d, err := r.x.Policy(r.ctx, nil, "", func(p *payload.Policy) error {
		p.CatalogSigners = append(p.CatalogSigners, payload.CatalogSigner{KeyID: sb.KeyID(), Pub: b64(sb), Name: "B"})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if code, msg := r.imp(r.sign(d, f.Keys.Root())); code != refusal.OK {
		t.Fatal(code, msg)
	}
	r.revoke(payload.RevItem{Kind: "task_id", Ref: "lab.x"})
	// POLICY 3 removes A: the round has the checkpoint part and the CATALOG.
	a := signer.Ed25519(f.Keys.CatalogKey()).KeyID()
	pd, comps, err := r.x.PolicyRound(r.ctx, nil, "", func(p *payload.Policy) error {
		p.CatalogSigners = p.CatalogSigners[1:]
		if p.CatalogSigners[0].KeyID == a {
			t.Fatal("removed the wrong signer")
		}
		return nil
	})
	if err != nil || len(comps) != 2 || comps[0].Type != "REVOCATION" || comps[1].Type != "CATALOG" {
		t.Fatalf("round: %v %d", err, len(comps))
	}
	var np payload.Policy
	pb, _ := pd.PayloadBytes()
	canonDecode(pb, &np)
	if np.CheckpointAnchor == nil || np.CheckpointAnchor.LastSeq != 2 || len(np.CheckpointAnchor.Parts) != 1 {
		t.Fatalf("anchor: %+v", np.CheckpointAnchor)
	}
	cc, err := draft.Check(comps[0], f.Installation, r.pins)
	if err != nil {
		t.Fatal(err)
	}
	if err := cc.Sign(signer.Ed25519(f.Keys.CatalogKey())); err == nil {
		t.Fatal("the removed signer counted for the round's checkpoint")
	}
	cp := r.sign(comps[0], kb)
	if dg, _ := comps[0].Digest(); dg != np.CheckpointAnchor.Parts[0] {
		t.Fatalf("anchor part digest %s, part %s", np.CheckpointAnchor.Parts[0], dg)
	}
	penv := r.sign(pd, f.Keys.Root())
	if code, msg := r.imp(penv); code != refusal.Schema || !strings.Contains(msg, "import its 1 part(s) first") {
		t.Fatalf("POLICY before its set: %s %s", code, msg)
	}
	// A POLICY that removes the signer without an anchor is refused too.
	bare, _ := r.x.Policy(r.ctx, nil, "", func(p *payload.Policy) error { p.CatalogSigners = p.CatalogSigners[1:]; return nil })
	if code, msg := r.imp(r.sign(bare, f.Keys.Root())); code != refusal.Schema || !strings.Contains(msg, "no checkpoint_anchor") {
		t.Fatalf("removal without anchor: %s %s", code, msg)
	}
	for _, env := range [][]byte{cp, penv, r.sign(comps[1], kb)} {
		if code, msg := r.imp(env); code != refusal.OK {
			t.Fatal(code, msg)
		}
	}
	if got := r.seqs(0); got != "c2" {
		t.Fatalf("fresh device: %q", got)
	}
	// The next ordinary revocation by B links to the set's head; a new device gets the set, then it.
	d, err = r.x.Revocation(r.ctx, []payload.RevItem{{Kind: "task_id", Ref: "lab.y"}}, "after")
	if err != nil {
		t.Fatal(err)
	}
	if code, msg := r.imp(r.sign(d, kb)); code != refusal.OK {
		t.Fatal(code, msg)
	}
	if got := r.seqs(0); got != "c2 r3" {
		t.Fatalf("fresh device after rev 3: %q", got)
	}
}
