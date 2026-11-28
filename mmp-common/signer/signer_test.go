// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package signer

import (
	"crypto"
	"crypto/ed25519"
	"testing"

	"mmp/common/envelope"
	"mmp/common/refusal"
)

type short struct{ Signer }

func (short) Sign([]byte) ([]byte, error) { return []byte{1, 2, 3}, nil }

func TestSignEnvelope(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	s := Ed25519(priv)
	if s.Alg() != "ed25519" || !s.Public().(ed25519.PublicKey).Equal(priv.Public()) {
		t.Fatal("accessors")
	}
	env, _ := envelope.New("CATALOG", 1, "inst", map[string]any{"generation": 1, "created_at": 1, "active": []string{}})
	if err := SignEnvelope(env, s); err != nil {
		t.Fatal(err)
	}
	if err := SignEnvelope(env, s); err == nil {
		t.Fatal("second signature by the same key accepted")
	}
	raw, _ := env.JSON()
	o, code, err := envelope.Open(raw, "inst")
	if code != refusal.OK {
		t.Fatal(err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	if got := o.ValidKeys(map[string]envelope.Key{s.KeyID(): {ID: s.KeyID(), Alg: "ed25519", Ed: pub}}); len(got) != 1 {
		t.Fatalf("signature does not verify: %v", got)
	}
	_, other, _ := ed25519.GenerateKey(nil)
	if err := SignEnvelope(env, short{Ed25519(other)}); err == nil {
		t.Fatal("short signature accepted")
	}
	var _ crypto.PublicKey = s.Public()
}
