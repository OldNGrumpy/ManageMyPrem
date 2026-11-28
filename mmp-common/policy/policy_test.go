// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package policy

import (
	"crypto/ed25519"
	"testing"

	"mmp/common/devtrust"
	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/common/refusal"
)

const inst = "01928f3e-0000-7000-8000-0000000000aa"

func jobKey() payload.JobKey {
	pub := ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey)
	return payload.JobKey{KeyID: ids.Ed25519KeyID(pub), Alg: "ed25519", Pub: envelope.B64.EncodeToString(pub), NotBefore: 0, NotAfter: 4000000000}
}

func build(t *testing.T, k *devtrust.Keys, v int64, edit func(*payload.Policy), signers ...ed25519.PrivateKey) []byte {
	t.Helper()
	p, err := k.PolicyPayload(devtrust.PolicyOpts{Version: v, CreatedAt: 1000, JobKeys: []payload.JobKey{jobKey()}})
	if err != nil {
		t.Fatal(err)
	}
	p.ServerTLSCAs = []payload.TLSCA{{SPKISHA256: "sha256:" + string(make64('a')), Cert: "AA"}}
	if edit != nil {
		edit(p)
	}
	if signers == nil {
		signers = []ed25519.PrivateKey{k.Root()}
	}
	env, err := devtrust.Sign("POLICY", inst, p, signers...)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func make64(c byte) []byte {
	b := make([]byte, 64)
	for i := range b {
		b[i] = c
	}
	return b
}

func TestChain(t *testing.T) {
	k, _ := devtrust.New(inst, "mmp.example.test")
	other, _ := devtrust.New(inst, "mmp.example.test")
	p1 := build(t, k, 1, nil)

	if _, code, _ := VerifyFirst(p1, inst, []string{other.RootKeyID()}); code != refusal.SigThreshold {
		t.Fatalf("first policy with an unpinned root: %s", code)
	}
	if _, code, _ := VerifyFirst(p1, "01928f3e-0000-7000-8000-0000000000bb", []string{k.RootKeyID()}); code != refusal.Installation {
		t.Fatalf("other installation: %s", code)
	}
	v1, code, err := VerifyFirst(p1, inst, []string{k.RootKeyID()})
	if code != refusal.OK {
		t.Fatal(code, err)
	}
	cur := v1.Policy

	if _, code, _ := VerifyNext(cur, p1, inst); code != refusal.VersionRollback {
		t.Fatalf("same version: %s", code)
	}
	if _, code, _ := VerifyNext(cur, build(t, k, 2, nil, other.Root()), inst); code != refusal.SigThreshold {
		t.Fatalf("signed by a stranger: %s", code)
	}
	// Root rotation to other's root: needs old and new.
	rotate := func(p *payload.Policy) { p.Roots = payload.Roots{Threshold: 1, Keys: []payload.RootKey{rootOf(other)}} }
	if _, code, _ := VerifyNext(cur, build(t, k, 2, rotate, k.Root()), inst); code != refusal.SigThreshold {
		t.Fatalf("rotation signed by old root only: %s", code)
	}
	v2, code, _ := VerifyNext(cur, build(t, k, 2, rotate, k.Root(), other.Root()), inst)
	if code != refusal.OK {
		t.Fatalf("rotation signed by both: %s", code)
	}
	if len(RootKeys(v2.Policy)) != 1 || RootKeys(v2.Policy)[other.RootKeyID()].ID == "" {
		t.Fatal("rotated roots")
	}

	// Downgrades.
	harden := func(p *payload.Policy) { p.Mode = "hardened" }
	v3, code, _ := VerifyNext(cur, build(t, k, 3, harden), inst)
	if code != refusal.OK || v3.Downgraded {
		t.Fatal("hardening is not a downgrade", code)
	}
	if _, code, _ := VerifyNext(v3.Policy, build(t, k, 4, nil), inst); code != refusal.DowngradeUnacked {
		t.Fatalf("hardened → simple without ack: %s", code)
	}
	ack := true
	v4, code, _ := VerifyNext(v3.Policy, build(t, k, 4, func(p *payload.Policy) { p.DowngradeAck = &ack }), inst)
	if code != refusal.OK || !v4.Downgraded {
		t.Fatalf("acked downgrade: %s %v", code, v4)
	}
	browser := func(p *payload.Policy) { p.ApprovalRules.Allowed["job"] = []string{"browser", "client"} }
	if _, code, _ := VerifyNext(cur, build(t, k, 5, browser), inst); code != refusal.DowngradeUnacked {
		t.Fatalf("browser origin newly allowed: %s", code)
	}
	// Semantic check: a key ID that doesn't match its key.
	bad := func(p *payload.Policy) { p.CatalogSigners[0].KeyID = p.Roots.Keys[0].KeyID }
	if _, code, _ := VerifyNext(cur, build(t, k, 6, bad), inst); code != refusal.Schema {
		t.Fatalf("catalog signer key ID mismatch: %s", code)
	}
}

func rootOf(k *devtrust.Keys) payload.RootKey {
	pub := k.Root().Public().(ed25519.PublicKey)
	return payload.RootKey{KeyID: ids.Ed25519KeyID(pub), Pub: envelope.B64.EncodeToString(pub)}
}

func TestJobKeysAt(t *testing.T) {
	p := &payload.Policy{ServerJobKeys: []payload.JobKey{jobKey()}}
	p.ServerJobKeys[0].NotBefore, p.ServerJobKeys[0].NotAfter = 100, 200
	if len(JobKeysAt(p, 99)) != 0 || len(JobKeysAt(p, 100)) != 1 || len(JobKeysAt(p, 200)) != 1 || len(JobKeysAt(p, 201)) != 0 {
		t.Fatal("job key validity window")
	}
	p.ServerJobKeys[0].Alg = "es256" // registered alg wins: an ed25519 key registered as es256 is unusable
	if len(JobKeysAt(p, 150)) != 0 {
		t.Fatal("alg not bound to the key")
	}
}
