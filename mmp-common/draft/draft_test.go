// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package draft

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"mmp/common/devtrust"
	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/common/policy"
	"mmp/common/refusal"
	"mmp/common/signer"
	"mmp/common/webauthn"
)

const inst = "01928f3e-0000-7000-8000-0000000000aa"

type world struct {
	t      *testing.T
	k      *devtrust.Keys
	extra  []ed25519.PrivateKey // further root keys for M of N
	pols   []json.RawMessage
	policy *payload.Policy
}

func key(seed byte) ed25519.PrivateKey {
	s := make([]byte, 32)
	s[0] = seed
	return ed25519.NewKeyFromSeed(s)
}

func entry(k ed25519.PrivateKey) payload.RootKey {
	pub := k.Public().(ed25519.PublicKey)
	return payload.RootKey{KeyID: ids.Ed25519KeyID(pub), Pub: envelope.B64.EncodeToString(pub)}
}

func newWorld(t *testing.T) *world {
	k, _ := devtrust.New(inst, "mmp.example.test")
	w := &world{t: t, k: k}
	p := w.policyPayload(1)
	env, err := devtrust.Sign("POLICY", inst, p, k.Root())
	if err != nil {
		t.Fatal(err)
	}
	w.pols = []json.RawMessage{env}
	w.policy = p
	return w
}

func (w *world) policyPayload(v int64) *payload.Policy {
	jk := entry(key(9))
	p, err := w.k.PolicyPayload(devtrust.PolicyOpts{Version: v, CreatedAt: 1000,
		JobKeys: []payload.JobKey{{KeyID: jk.KeyID, Alg: "ed25519", Pub: jk.Pub, NotBefore: 0, NotAfter: 4000000000}}})
	if err != nil {
		w.t.Fatal(err)
	}
	p.ServerTLSCAs = []payload.TLSCA{{SPKISHA256: "sha256:" + strings.Repeat("a", 64), Cert: "AA"}}
	return p
}

func (w *world) pins() []string { return []string{w.k.RootKeyID()} }

func (w *world) draft(typ string, p any, ctx Context) *Draft {
	if ctx.Policies == nil {
		ctx.Policies = w.pols
	}
	d, err := New(typ, inst, p, ctx)
	if err != nil {
		w.t.Fatal(err)
	}
	return d
}

func code(err error) refusal.Code {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return "?"
}

func TestFirstPolicyRoundTrip(t *testing.T) {
	w := newWorld(t)
	d := w.draft("POLICY", w.policy, Context{Policies: []json.RawMessage{}})
	path := filepath.Join(t.TempDir(), "p.draft.json")
	if err := d.Save(path); err != nil {
		t.Fatal(err)
	}
	d, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Check(d, inst, []string{w.k.RootKeyID()})
	if err != nil {
		t.Fatal(err)
	}
	if c.Complete() {
		t.Fatal("complete without signatures")
	}
	if err := c.Sign(signer.Ed25519(w.k.CatalogKey())); err == nil {
		t.Fatal("catalog key accepted for a POLICY")
	}
	if err := c.Sign(signer.Ed25519(w.k.Root())); err != nil {
		t.Fatal(err)
	}
	if !c.Complete() {
		t.Fatal(c.Rule.Status(c.Valid))
	}
	raw, _ := d.EnvelopeJSON()
	if _, code, err := policy.VerifyFirst(raw, inst, []string{w.k.RootKeyID()}); code != refusal.OK {
		t.Fatal(err)
	}
	// Saved and reloaded, the signature still verifies.
	d.Save(path)
	d2, _ := Load(path)
	if _, err := Check(d2, inst, []string{w.k.RootKeyID()}); err != nil {
		t.Fatal(err)
	}
	if r := Review(c); !strings.Contains(r, "POLICY version 1") || !strings.Contains(r, "ADDED") || !strings.Contains(r, "complete") {
		t.Fatal(r)
	}
	// Pinned to another root: nothing counts.
	c, _ = Check(d2, inst, []string{entry(key(7)).KeyID})
	if c.Complete() {
		t.Fatal("unpinned root counted")
	}
	if _, err := Check(d2, "01928f3e-0000-7000-8000-0000000000bb", []string{w.k.RootKeyID()}); code(err) != refusal.Envelope {
		t.Fatal("other installation accepted", err)
	}
}

// Hardened mode: POLICY 2 rotates to 2 of 3 roots. It needs the old root and two of the new ones (M of N key
// files, each adding its signature to the same draft).
func TestHardenedRotation(t *testing.T) {
	w := newWorld(t)
	r2, r3 := key(2), key(3)
	p := w.policyPayload(2)
	p.Mode = "hardened"
	p.Roots = payload.Roots{Threshold: 2, Keys: []payload.RootKey{entry(w.k.Root()), entry(r2), entry(r3)}}
	p.CatalogThresholds = map[string]int64{"read-only": 1, "change": 1, "privileged": 1}
	d := w.draft("POLICY", p, Context{})
	c, err := Check(d, inst, []string{w.k.RootKeyID()})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Rule.AllOf) != 2 {
		t.Fatalf("rotation rule: %+v", c.Rule)
	}
	c.Sign(signer.Ed25519(w.k.Root()))
	if c.Complete() {
		t.Fatal("complete with one of two new roots")
	}
	// The draft travels to the next signer: reload it and add the second key.
	b, _ := json.Marshal(d)
	d2, _ := Parse(b)
	c2, err := Check(d2, inst, []string{w.k.RootKeyID()})
	if err != nil {
		t.Fatal(err)
	}
	if err := c2.Sign(signer.Ed25519(r3)); err != nil {
		t.Fatal(err)
	}
	if !c2.Complete() {
		t.Fatal(c2.Rule.Status(c2.Valid))
	}
	if err := c2.Sign(signer.Ed25519(r3)); err == nil {
		t.Fatal("same key twice")
	}
	raw, _ := d2.EnvelopeJSON()
	if _, code, err := policy.VerifyNext(w.policy, raw, inst); code != refusal.OK {
		t.Fatal(err)
	}
	if r := Review(c2); !strings.Contains(r, "mode           hardened   (CHANGED, was simple)") || !strings.Contains(r, "root threshold 2 of 3") {
		t.Fatal(r)
	}

	// A downgrade without downgrade_ack is refused before anyone signs.
	w.pols = append(w.pols, raw)
	w.policy = p
	p3 := w.policyPayload(3)
	if _, err := Check(w.draft("POLICY", p3, Context{}), inst, []string{w.k.RootKeyID()}); code(err) != refusal.DowngradeUnacked {
		t.Fatal("downgrade without ack:", err)
	}
	yes := true
	p3.DowngradeAck = &yes
	c3, err := Check(w.draft("POLICY", p3, Context{}), inst, []string{w.k.RootKeyID()})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(Review(c3), "DOWNGRADE") {
		t.Fatal("review lacks the downgrade flag")
	}
	// Tampering after a signature: the signature no longer verifies.
	c3.Sign(signer.Ed25519(r2))
	p3.CreatedAt++
	tampered := w.draft("POLICY", p3, Context{})
	tampered.Sigs = c3.Draft.Sigs
	if _, err := Check(tampered, inst, []string{w.k.RootKeyID()}); err == nil || !strings.Contains(err.Error(), "changed after") {
		t.Fatal("tampered draft accepted:", err)
	}
}

func task(body string) payload.Task {
	return payload.Task{TaskID: "lab.x", Version: "1.0.0", Name: "X", OS: []payload.TaskOS{{Family: "ubuntu", MinVersion: "22.04"}},
		Kind: "script", Interpreter: "bash", Body: body, RunAs: "unprivileged", Risk: "read-only", Reboot: "never", Network: "none",
		TimeoutS: 60, Output: payload.TaskOutput{Format: "text"}, Params: map[string]payload.ParamSpec{}}
}

func TestTaskReview(t *testing.T) {
	w := newWorld(t)
	prev, _, _ := w.k.Task(task("echo one\n"))
	tk := task("echo one\necho two\u202e\n")
	c, err := Check(w.draft("TASK", tk, Context{Previous: prev, HistoryRisk: "read-only"}), inst, w.pins())
	if err != nil {
		t.Fatal(err)
	}
	if c.Effective != "read-only" || c.Rule.AllOf[0].Threshold != 1 {
		t.Fatal(c.Effective, c.Rule)
	}
	r := Review(c)
	for _, want := range []string{"EFFECTIVE RISK read-only", "   2 | echo two\\u{202E}", "+ echo two", "invisible characters"} {
		if !strings.Contains(r, want) {
			t.Errorf("review lacks %q:\n%s", want, r)
		}
	}
	if err := c.Sign(signer.Ed25519(w.k.Root())); err == nil {
		t.Fatal("trust root counted as catalog signer")
	}
	if err := c.Sign(signer.Ed25519(w.k.CatalogKey())); err != nil || !c.Complete() {
		t.Fatal(err)
	}
	// History raises the effective risk; a root-profile task shows its writable paths first.
	tk = task("echo hi\n")
	tk.RunAs, tk.Risk = "system", "change"
	tk.Sandbox = map[string]any{"ReadWritePaths": []any{"/etc/myapp"}}
	c, err = Check(w.draft("TASK", tk, Context{}), inst, w.pins())
	if err != nil {
		t.Fatal(err)
	}
	if r := Review(c); !strings.HasPrefix(r, "!!!") || !strings.Contains(r, "!!!   /etc/myapp") || !strings.Contains(r, "R172") {
		t.Fatal(r)
	}
	if _, err := Check(w.draft("TASK", task("x"), Context{HistoryRisk: "bogus"}), inst, w.pins()); err == nil {
		t.Fatal("bad history_risk accepted")
	}
	bad := task("x")
	bad.TimeoutS = 0
	if _, err := Check(w.draft("TASK", bad, Context{}), inst, w.pins()); code(err) != refusal.Schema {
		t.Fatal("schema-invalid task:", err)
	}
	if _, err := Check(w.draft("TASK", task("x"), Context{Policies: []json.RawMessage{}}), inst, w.pins()); err == nil {
		t.Fatal("task without a policy chain accepted")
	}
}

func TestCatalog(t *testing.T) {
	w := newWorld(t)
	t1, d1, _ := w.k.Task(task("a\n"))
	prev, _ := w.k.Catalog(1, 1000, []string{d1})
	t2, d2, _ := w.k.Task(task("b\n"))
	cat := payload.Catalog{Generation: 2, CreatedAt: 2000, Active: []string{d2}}
	c, err := Check(w.draft("CATALOG", cat, Context{Previous: prev, Items: []json.RawMessage{t1, t2}}), inst, w.pins())
	if err != nil {
		t.Fatal(err)
	}
	r := Review(c)
	if !strings.Contains(r, "+ ADDED   lab.x 1.0.0") || !strings.Contains(r, "- REMOVED lab.x 1.0.0") || !strings.Contains(r, "generation 1 => 2") {
		t.Fatal(r)
	}
	cat.Generation = 1
	if _, err := Check(w.draft("CATALOG", cat, Context{Previous: prev}), inst, w.pins()); code(err) != refusal.VersionRollback {
		t.Fatal("rollback accepted", err)
	}
	cat.Generation = 3
	c, _ = Check(w.draft("CATALOG", cat, Context{Previous: prev}), inst, w.pins())
	if !strings.Contains(strings.Join(c.Warnings, "\n"), "not in the draft's context") {
		t.Fatal(c.Warnings)
	}
}

func TestRevocation(t *testing.T) {
	w := newWorld(t)
	dig := "sha256:" + strings.Repeat("b", 64)
	r1 := payload.Revocation{RevocationSeq: 1, Items: []payload.RevItem{{Kind: "task_digest", Ref: dig}}, Reason: "broken"}
	c, err := Check(w.draft("REVOCATION", r1, Context{}), inst, w.pins())
	if err != nil {
		t.Fatal(err)
	}
	if c.Rule.AllOf[0].Threshold != 1 || c.Rule.Or == nil {
		t.Fatal(c.Rule)
	}
	c.Sign(signer.Ed25519(w.k.CatalogKey()))
	env1, _ := c.Draft.EnvelopeJSON()
	d1, _ := c.Draft.Digest()

	// seq 2 must link to seq 1.
	wrong := "sha256:" + strings.Repeat("c", 64)
	r2 := payload.Revocation{RevocationSeq: 2, Items: []payload.RevItem{{Kind: "task_id", Ref: "lab.x"}}, Reason: "gone", PrevDigest: &wrong}
	if _, err := Check(w.draft("REVOCATION", r2, Context{Revocations: []json.RawMessage{env1}}), inst, w.pins()); code(err) != refusal.RevocationFork {
		t.Fatal("broken chain accepted:", err)
	}
	r2.PrevDigest = &d1
	c, err = Check(w.draft("REVOCATION", r2, Context{Revocations: []json.RawMessage{env1}}), inst, w.pins())
	if err != nil {
		t.Fatal(err)
	}
	if catID := ids.Ed25519KeyID(w.k.CatalogKey().Public().(ed25519.PublicKey)); len(c.History) != 1 || len(c.History[0].Signers) != 1 || c.History[0].Signers[0] != catID {
		t.Fatal(c.History)
	}
	// A task_id item needs the privileged threshold (1 in simple mode) or the trust root.
	if !strings.Contains(c.Rule.AllOf[0].Name, "privileged") {
		t.Fatal(c.Rule.AllOf[0].Name)
	}
	if err := c.Sign(signer.Ed25519(w.k.Root())); err != nil || !c.Complete() {
		t.Fatal("trust root alone should complete a revocation", err)
	}
	if r := Review(c); !strings.Contains(r, "task_id lab.x") || !strings.Contains(r, "or trust root") {
		t.Fatal(r)
	}
}

func TestLineDiff(t *testing.T) {
	got := LineDiff([]string{"a", "b", "c"}, []string{"a", "x", "c"})
	if got != "  a\n- b\n+ x\n  c\n" {
		t.Fatalf("%q", got)
	}
	if LineDiff([]string{"a"}, []string{"a"}) != "(unchanged)\n" {
		t.Fatal("unchanged")
	}
}

// N158: an unconfigured signer signs only the bootstrap POLICY (version 1, no chain), self-vouched and said so.
func TestUnconfigured(t *testing.T) {
	w := newWorld(t)
	c, err := Check(w.draft("POLICY", w.policy, Context{Policies: []json.RawMessage{}}), "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Bootstrap || !strings.Contains(Review(c), "BOOTSTRAP") {
		t.Fatal("bootstrap not flagged")
	}
	if err := c.Sign(signer.Ed25519(w.k.Root())); err != nil || !c.Complete() {
		t.Fatal(err)
	}
	p2 := w.policyPayload(2)
	v5 := w.policyPayload(5)
	refused := map[string]*Draft{
		"POLICY 2":                w.draft("POLICY", p2, Context{}),
		"first POLICY, version 5": w.draft("POLICY", v5, Context{Policies: []json.RawMessage{}}),
		"TASK":                    w.draft("TASK", task("x\n"), Context{}),
		"REVOCATION":              w.draft("REVOCATION", payload.Revocation{RevocationSeq: 1, Items: []payload.RevItem{{Kind: "task_id", Ref: "lab.x"}}, Reason: "r"}, Context{}),
	}
	for name, d := range refused {
		if _, err := Check(d, inst, nil); !errors.Is(err, ErrNotConfigured) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// N167: a BASELINE companion of a root rotation is judged under the round's POLICY: only the new roots count.
func TestRoundCompanion(t *testing.T) {
	w := newWorld(t)
	r2, r3 := key(2), key(3)
	p := w.policyPayload(2)
	p.Roots = payload.Roots{Threshold: 2, Keys: []payload.RootKey{entry(r2), entry(r3)}}
	pd := w.draft("POLICY", p, Context{})
	pdg, _ := pd.Digest()
	pb, _ := pd.PayloadBytes()
	round := &Round{ID: "01928f3e-0000-7000-8000-0000000000ee", Drafts: []string{"POLICY 2", "BASELINE 2"}, Reason: "trust root keys change"}
	pd.Context.Round = round
	prev, _ := w.k.Baseline(1, 900, map[string]payload.ClassBaseline{"lab": devtrust.DefaultClass()})
	bl := payload.Baseline{BaselineVersion: 2, CreatedAt: 1000, Classes: map[string]payload.ClassBaseline{"lab": devtrust.DefaultClass()}}
	comp := &Round{ID: round.ID, Drafts: round.Drafts, Reason: round.Reason, Policy: pb, PolicyDigest: pdg}
	bd := w.draft("BASELINE", bl, Context{Previous: prev, Round: comp})
	c, err := Check(bd, inst, w.pins())
	if err != nil {
		t.Fatal(err)
	}
	if c.Pending == nil || c.Pending.PolicyVersion != 2 {
		t.Fatal("not judged under the round POLICY")
	}
	if err := c.Sign(signer.Ed25519(w.k.Root())); err == nil {
		t.Fatal("the old root counted for a companion of the rotation")
	}
	c.Sign(signer.Ed25519(r2))
	c.Sign(signer.Ed25519(r3))
	if !c.Complete() {
		t.Fatal(c.Rule.Status(c.Valid))
	}
	r := Review(c)
	if !strings.Contains(r, "SIGNING ROUND "+round.ID) || !strings.Contains(r, "POLICY 2 + BASELINE 2") || !strings.Contains(r, pdg) {
		t.Fatal(r)
	}
	pc, err := Check(pd, inst, w.pins())
	if err != nil || !strings.Contains(Review(pc), "SIGNING ROUND") {
		t.Fatal("the POLICY draft's review lacks the round", err)
	}
	// A companion whose round POLICY doesn't match its digest is refused.
	bad := *comp
	bad.PolicyDigest = "sha256:" + strings.Repeat("0", 64)
	if _, err := Check(w.draft("BASELINE", bl, Context{Previous: prev, Round: &bad}), inst, w.pins()); err == nil {
		t.Fatal("round POLICY digest mismatch accepted")
	}
}

func TestReviewApproverWarning(t *testing.T) {
	w := newWorld(t)
	review := func(edit func(p *payload.Policy)) string {
		p := w.policyPayload(2)
		edit(p)
		c, err := Check(w.draft("POLICY", p, Context{}), inst, w.pins())
		if err != nil {
			t.Fatal(err)
		}
		return Review(c)
	}
	for _, c := range []struct {
		name string
		edit func(p *payload.Policy)
		want string
	}{
		{"device_record only", func(p *payload.Policy) {}, "WARNING: after this POLICY no approver can approve jobs"},
		{"no approvers", func(p *payload.Policy) { p.Approvers = []webauthn.Approver{} }, "WARNING: after this POLICY no approver can approve jobs"},
		{"one approver", func(p *payload.Policy) { p.Approvers = []webauthn.Approver{w.k.ApproverEntry("approve", "request")} }, ""},
		{"hardened, one approver", func(p *payload.Policy) {
			p.Approvers = []webauthn.Approver{w.k.ApproverEntry("approve", "request")}
			p.ApprovalRules.RequireDistinctApprover = true
		}, "WARNING: hardened mode needs 2 approvers, this POLICY leaves 1"},
	} {
		r := review(c.edit)
		if c.want == "" {
			if strings.Contains(r, "WARNING:") {
				t.Errorf("%s: unexpected warning:\n%s", c.name, r)
			}
			continue
		}
		i, j := strings.Index(r, c.want), strings.Index(r, "--- signatures ---")
		if i < 0 || j < 0 || i > j {
			t.Errorf("%s: want %q above the signatures:\n%s", c.name, c.want, r)
		}
	}
}
