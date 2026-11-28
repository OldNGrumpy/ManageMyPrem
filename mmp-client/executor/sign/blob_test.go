// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package sign

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"testing"

	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/common/policy"
	"mmp/common/signer"
)

// es256 stands in for the TPM signer: same interface, SHA-256 then the 64-byte r||s form NCryptSignHash returns.
type es256 struct{ k *ecdsa.PrivateKey }

func (s es256) KeyID() string            { id, _ := ids.P256KeyID(&s.k.PublicKey); return id }
func (s es256) Alg() string              { return "es256" }
func (s es256) Public() crypto.PublicKey { return &s.k.PublicKey }
func (s es256) Sign(msg []byte) ([]byte, error) {
	h := sha256.Sum256(msg)
	r, ss, err := ecdsa.Sign(rand.Reader, s.k, h[:])
	if err != nil {
		return nil, err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	ss.FillBytes(sig[32:])
	return sig, nil
}

func TestECCPublicBlobAndES256Key(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	blob := make([]byte, 8+64)
	binary.LittleEndian.PutUint32(blob[0:4], 0x31534345) // BCRYPT_ECDSA_PUBLIC_P256_MAGIC
	binary.LittleEndian.PutUint32(blob[4:8], 32)
	k.X.FillBytes(blob[8:40])
	k.Y.FillBytes(blob[40:72])
	pub, err := ParseECCPublicBlob(blob)
	if err != nil || pub.X.Cmp(k.X) != 0 || pub.Y.Cmp(k.Y) != 0 {
		t.Fatalf("blob: %v", err)
	}
	blob[40] ^= 1
	if _, err := ParseECCPublicBlob(blob); err == nil {
		t.Fatal("point off the curve accepted")
	}
	if _, err := ParseECCPublicBlob(blob[:40]); err == nil {
		t.Fatal("short blob accepted")
	}

	// An es256 executor key as Windows builds it signs envelopes the common verifier accepts with the DEVICE_RECORD
	// key (policy.KeyFor), the server's and executor's path for executor-signed objects.
	ek, _ := k.PublicKey.ECDH()
	id, _ := ids.P256KeyID(&k.PublicKey)
	pk := payload.ExecutorKey{KeyID: id, Alg: "es256", Pub: envelope.B64.EncodeToString(ek.Bytes())}
	key := FromSigner(es256{k}, pk, "01928f3e-0000-7000-8000-0000000000aa")
	raw, err := key.Sign("STATUS", map[string]any{"x": int64(1)})
	if err != nil {
		t.Fatal(err)
	}
	vk, ok := policy.KeyFor(pk.KeyID, pk.Alg, pk.Pub)
	if !ok {
		t.Fatal("policy.KeyFor refused the es256 executor key")
	}
	var out map[string]any
	if _, code, err := envelope.Verify(raw, "01928f3e-0000-7000-8000-0000000000aa", map[string]envelope.Key{vk.ID: vk}, 1, &out); err != nil {
		t.Fatalf("verify: %s %v", code, err)
	}
	var env struct {
		Sigs []envelope.Sig `json:"sigs"`
	}
	json.Unmarshal(raw, &env)
	if len(env.Sigs) != 1 || env.Sigs[0].Alg != "es256" || env.Sigs[0].KeyID != id || len(env.Sigs[0].KeyID) < 5 || env.Sigs[0].KeyID[:5] != "p256:" {
		t.Fatalf("sigs: %+v", env.Sigs)
	}
	var _ signer.Signer = es256{k}
}
