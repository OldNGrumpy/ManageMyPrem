// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package export_test

import (
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	"mmp/common/draft"
	"mmp/common/payload"
	"mmp/common/signer"
	"mmp/server/internal/export"
	"mmp/server/internal/fixture"
)

// The round trip of LLD Server 6.1 in process: export a draft, check and sign it as mmp-sign does, import it.
func TestRoundTrip(t *testing.T) {
	f := fixture.New(t)
	ctx := context.Background()
	x := &export.Exporter{DB: f.DB, InstallationID: f.Installation, Now: time.Now}
	pins := []string{f.Keys.RootKeyID()}
	signImport := func(d *draft.Draft, keys ...ed25519.PrivateKey) *draft.Checked {
		t.Helper()
		c, err := draft.Check(d, f.Installation, pins)
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range keys {
			if err := c.Sign(signer.Ed25519(k)); err != nil {
				t.Fatal(err)
			}
		}
		if !c.Complete() {
			t.Fatalf("%s incomplete:\n%s", d.Type, c.Rule.Status(c.Valid))
		}
		env, _ := d.EnvelopeJSON()
		if _, err := f.Importer.Import(ctx, env, "test"); err != nil {
			t.Fatalf("import %s: %v", d.Type, err)
		}
		return c
	}

	// TASK: the previous version and the risk history come along.
	tk := fixture.Script("lab.uptime", "uptime -p\n", "text")
	tk.Version = "1.1.0"
	d, err := x.Task(ctx, tk)
	if err != nil {
		t.Fatal(err)
	}
	if d.Context.HistoryRisk != "read-only" || len(d.Context.Previous) == 0 || len(d.Context.Policies) != 1 {
		t.Fatalf("task context: %+v", d.Context)
	}
	c := signImport(d, f.Keys.CatalogKey())
	newTask := c.Digest

	// CATALOG: generation 2 with the new version added.
	d, err = x.Catalog(ctx, nil, []string{newTask}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var cat payload.Catalog
	if err := draftPayload(d, &cat); err != nil || cat.Generation != 2 || len(cat.Active) != 2 || len(d.Context.Items) != 2 {
		t.Fatalf("catalog draft: %+v %v", cat, err)
	}
	signImport(d, f.Keys.CatalogKey())
	if _, err := x.Catalog(ctx, nil, []string{"sha256:" + string(make([]byte, 0))}, nil); err == nil {
		t.Fatal("unknown digest exported")
	}

	// BASELINE 2 adds a class.
	d, err = x.Baseline(ctx, map[string]payload.ClassBaseline{"web": export.LabClass()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	signImport(d, f.Keys.Root())

	// POLICY 2 adds a second catalog signer and needs two for change tasks.
	_, cat2, _ := ed25519.GenerateKey(nil)
	s2 := signer.Ed25519(cat2)
	d, err = x.Policy(ctx, nil, "", func(p *payload.Policy) error {
		p.CatalogSigners = append(p.CatalogSigners, payload.CatalogSigner{KeyID: s2.KeyID(), Pub: b64(s2), Name: "second"})
		p.CatalogThresholds["change"] = 2
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	signImport(d, f.Keys.Root())

	// REVOCATIONs 1 and 2, chained.
	d, err = x.Revocation(ctx, []payload.RevItem{{Kind: "task_digest", Ref: f.Tasks["lab.uptime"]}}, "old version")
	if err != nil {
		t.Fatal(err)
	}
	r1 := signImport(d, f.Keys.CatalogKey())
	d, err = x.Revocation(ctx, []payload.RevItem{{Kind: "task_id", Ref: "lab.gone"}}, "gone")
	if err != nil {
		t.Fatal(err)
	}
	var r payload.Revocation
	draftPayload(d, &r)
	if r.RevocationSeq != 2 || r.PrevDigest == nil || *r.PrevDigest != r1.Digest || len(d.Context.Revocations) != 1 {
		t.Fatalf("revocation 2 draft: %+v", r)
	}
	signImport(d, f.Keys.CatalogKey()) // privileged threshold is 1 in this policy
}

func draftPayload(d *draft.Draft, out any) error {
	b, err := d.PayloadBytes()
	if err != nil {
		return err
	}
	return canonDecode(b, out)
}

// N167: a POLICY that changes the roots and drops a catalog signer comes with BASELINE and CATALOG drafts of the
// same round, judged under the new POLICY; a POLICY that changes neither has none.
func TestPolicyRound(t *testing.T) {
	f := fixture.New(t)
	ctx := context.Background()
	x := &export.Exporter{DB: f.DB, InstallationID: f.Installation, Now: time.Now}
	if _, comps, err := x.PolicyRound(ctx, nil, "", nil); err != nil || len(comps) != 0 {
		t.Fatalf("unchanged policy: %v %d companions", err, len(comps))
	}
	_, newRoot, _ := ed25519.GenerateKey(nil)
	_, newCat, _ := ed25519.GenerateKey(nil)
	nr, nc := signer.Ed25519(newRoot), signer.Ed25519(newCat)
	pd, comps, err := x.PolicyRound(ctx, nil, "", func(p *payload.Policy) error {
		p.Roots.Keys = append(p.Roots.Keys, payload.RootKey{KeyID: nr.KeyID(), Pub: b64(nr)})
		p.Roots.Threshold = 2
		p.CatalogSigners = []payload.CatalogSigner{{KeyID: nc.KeyID(), Pub: b64(nc), Name: "new"}}
		return nil
	})
	if err != nil || len(comps) != 2 || comps[0].Type != "BASELINE" || comps[1].Type != "CATALOG" {
		t.Fatalf("round: %v %d", err, len(comps))
	}
	if pd.Context.Round == nil || comps[0].Context.Round.ID != pd.Context.Round.ID || len(pd.Context.Round.Drafts) != 3 {
		t.Fatalf("round ids: %+v", pd.Context.Round)
	}
	pins := []string{f.Keys.RootKeyID()}
	bc, err := draft.Check(comps[0], f.Installation, pins)
	if err != nil {
		t.Fatal(err)
	}
	if err := bc.Sign(signer.Ed25519(f.Keys.Root())); err != nil || bc.Complete() {
		t.Fatal("the baseline companion needs the new roots' threshold (2)", err)
	}
	if err := bc.Sign(nr); err != nil || !bc.Complete() {
		t.Fatal(err)
	}
	cc, err := draft.Check(comps[1], f.Installation, pins)
	if err != nil {
		t.Fatal(err)
	}
	if err := cc.Sign(signer.Ed25519(f.Keys.CatalogKey())); err == nil {
		t.Fatal("the removed catalog signer counted")
	}
	// The round: POLICY (old and new roots), then the companions import under it.
	pc, _ := draft.Check(pd, f.Installation, pins)
	pc.Sign(signer.Ed25519(f.Keys.Root()))
	pc.Sign(nr)
	cc.Sign(nc)
	for _, d := range []*draft.Draft{pd, comps[0], comps[1]} {
		env, _ := d.EnvelopeJSON()
		if _, err := f.Importer.Import(ctx, env, "test"); err != nil {
			t.Fatalf("import %s: %v", d.Type, err)
		}
	}
}
