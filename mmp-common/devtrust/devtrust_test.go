// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package devtrust

import (
	"path/filepath"
	"testing"

	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/common/policy"
	"mmp/common/refusal"
)

const inst = "01928f3e-0000-7000-8000-0000000000aa"

// The objects devtrust builds pass the same checks an executor runs: the POLICY chain from the pinned root, and a
// DEVICE_RECORD whose software WebAuthn assertion verifies with mmp-common's webauthn (Common 6.2).
func TestObjectsVerify(t *testing.T) {
	k, err := New(inst, "mmp.example.test")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "keys.json")
	if err := k.Save(path); err != nil {
		t.Fatal(err)
	}
	if k, err = Load(path); err != nil {
		t.Fatal(err)
	}
	p, _ := k.PolicyPayload(PolicyOpts{Version: 1, CreatedAt: 100})
	p.ServerJobKeys = []payload.JobKey{{KeyID: k.RootKeyID(), Alg: "ed25519", Pub: p.Roots.Keys[0].Pub, NotBefore: 0, NotAfter: 10}}
	p.ServerTLSCAs = []payload.TLSCA{{SPKISHA256: "sha256:" + "00000000000000000000000000000000000000000000000000000000000000ff", Cert: "AA"}}
	env, _ := Sign("POLICY", inst, p, k.Root())
	v, code, err := policy.VerifyFirst(env, inst, []string{k.RootKeyID()})
	if code != refusal.OK {
		t.Fatal(code, err)
	}

	rec, err := k.DeviceRecord(payload.DeviceRecord{DeviceID: ids.NewUUIDv7(), RecordVersion: 1, Classes: []string{"lab"},
		ExecutorKey: payload.ExecutorKey{KeyID: p.Roots.Keys[0].KeyID, Alg: "ed25519", Pub: p.Roots.Keys[0].Pub}, OSFamily: "ubuntu", EnrolledAt: 100})
	if err != nil {
		t.Fatal(err)
	}
	o, code, err := envelope.Open(rec, inst)
	if code != refusal.OK {
		t.Fatal(code, err)
	}
	out := o.VerifyWebAuthn(v.Policy.Approvers, v.Policy.ApprovalRules.WebAuthn(), map[string]uint32{})
	if out.Code != refusal.OK || len(out.ValidKeys) != 1 || out.Entries[0].Code != refusal.OK {
		t.Fatalf("device record assertion: %+v", out)
	}
	if code, _, err := o.DecodeChecked(nil); code != refusal.OK {
		t.Fatal(code, err)
	}
}
