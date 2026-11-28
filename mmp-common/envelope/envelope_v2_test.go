// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package envelope

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
)

// N362: ver 2 objects signed by the library verify; the signing input is small and fixed-size whatever the payload,
// and the object digest stays SHA-256 of the object bytes.
func TestSignV2(t *testing.T) {
	_, edPriv, _ := ed25519.GenerateKey(nil)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	big := cancel{"d", make([]string, 1000), 5} // about 40 KB: under CANCEL's limit, far over a card's command
	for i := range big.JobIDs {
		big.JobIDs[i] = "0192a3b4-0000-7000-8000-000000000001"
	}
	e, err := New("CANCEL", 2, "inst", big)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.SignEd25519(edPriv); err != nil {
		t.Fatal(err)
	}
	if err := e.SignES256(p256); err != nil {
		t.Fatal(err)
	}
	raw, _ := e.JSON()
	o, code, err := Open(raw, "inst")
	if err != nil {
		t.Fatal(code, err)
	}
	if len(o.SigningInput) != 11+1+6+8+1+4+64 || !bytes.HasPrefix(o.SigningInput, []byte("mmp-sig/v1\x00")) {
		t.Fatalf("signing input %d bytes: %q", len(o.SigningInput), o.SigningInput[:12])
	}
	if !bytes.HasPrefix(o.ObjectBytes, []byte("MMP/CANCEL/v2\x00inst\x00")) {
		t.Fatal("object bytes")
	}
	edID := e.Sigs[0].KeyID
	pID := e.Sigs[1].KeyID
	keys := map[string]Key{edID: {ID: edID, Alg: "ed25519", Ed: edPriv.Public().(ed25519.PublicKey)}, pID: {ID: pID, Alg: "es256", P256: &p256.PublicKey}}
	if vk := o.ValidKeys(keys); len(vk) != 2 {
		t.Fatalf("valid keys %v", vk)
	}
	if SigInput("CANCEL", 2, string(make([]byte, 256)), nil) != nil {
		t.Fatal("over-long installation ID accepted")
	}
}
