// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package envelope

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"mmp/common/ids"
	"mmp/common/internal/vectors"
)

type cancel struct {
	DeviceID string   `json:"device_id"`
	JobIDs   []string `json:"job_ids"`
	IssuedAt int64    `json:"issued_at"`
}

func p256FromRaw(t *testing.T, raw []byte) *ecdsa.PublicKey {
	k, err := ecdh.P256().NewPublicKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(k)
	if err != nil {
		t.Fatal(err)
	}
	p, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	return p.(*ecdsa.PublicKey)
}

func TestVectors(t *testing.T) {
	for _, set := range []string{"envelope", "sig_form"} { // sig_form: N362, ver 2 signs the digest form
		t.Run(set, func(t *testing.T) { testSet(t, set) })
	}
}

func testSet(t *testing.T, set string) {
	b, err := os.ReadFile(filepath.Join(vectors.Dir(t), set+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		InstallationID string `json:"installation_id"`
		Keys           []struct {
			KeyID  string `json:"key_id"`
			Alg    string
			Public string `json:"public_b64"`
		}
	}
	vectors.Must(t, b, &file)
	keys := map[string]Key{}
	for _, k := range file.Keys {
		raw, err := B64.DecodeString(k.Public)
		if err != nil {
			t.Fatal(err)
		}
		key := Key{ID: k.KeyID, Alg: k.Alg}
		var id string
		switch k.Alg {
		case "ed25519":
			key.Ed = ed25519.PublicKey(raw)
			id = ids.Ed25519KeyID(key.Ed)
		case "es256":
			key.P256 = p256FromRaw(t, raw)
			id, _ = ids.P256KeyID(key.P256)
		}
		if id != k.KeyID {
			t.Errorf("key id %s: library computes %s", k.KeyID, id)
		}
		keys[k.KeyID] = key
	}
	for _, c := range vectors.Load(t, set) {
		var in struct {
			Env       string `json:"envelope_b64"`
			Threshold int
		}
		var ex struct {
			Code         string
			Digest       string
			ValidKeys    []string `json:"valid_keys"`
			SigningInput string   `json:"signing_input_hex"`
		}
		vectors.Must(t, c.Input, &in)
		vectors.Must(t, c.Expect, &ex)
		raw, err := B64.DecodeString(in.Env)
		if err != nil {
			t.Fatal(err)
		}
		var out cancel
		o, code, err := Verify(raw, file.InstallationID, keys, in.Threshold, &out)
		if string(code) != ex.Code {
			t.Errorf("%s: code %q (%v), want %q", c.Name, code, err, ex.Code)
			continue
		}
		if ex.Digest != "" {
			if o == nil || o.DigestString() != ex.Digest {
				t.Errorf("%s: digest mismatch", c.Name)
				continue
			}
			vk := o.ValidKeys(keys)
			if ex.ValidKeys == nil {
				ex.ValidKeys = []string{}
			}
			if !reflect.DeepEqual(vk, ex.ValidKeys) {
				t.Errorf("%s: valid keys %v, want %v", c.Name, vk, ex.ValidKeys)
			}
			if ex.SigningInput != "" && hex.EncodeToString(o.SigningInput) != ex.SigningInput {
				t.Errorf("%s: signing input %x, want %s", c.Name, o.SigningInput, ex.SigningInput)
			}
		}
	}
}

// Round trip: the library's own signer output verifies, and its JSON is canonical.
func TestSignRoundTrip(t *testing.T) {
	_, edPriv, _ := ed25519.GenerateKey(nil)
	e, err := New("CANCEL", 1, "inst", cancel{"d", []string{"j"}, 5})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.SignEd25519(edPriv); err != nil {
		t.Fatal(err)
	}
	raw, err := e.JSON()
	if err != nil {
		t.Fatal(err)
	}
	pub := edPriv.Public().(ed25519.PublicKey)
	keys := map[string]Key{ids.Ed25519KeyID(pub): {Alg: "ed25519", Ed: pub}}
	var out cancel
	if _, code, err := Verify(raw, "inst", keys, 1, &out); code != "" {
		t.Fatalf("%s %v", code, err)
	}
	if out.IssuedAt != 5 {
		t.Fatal(out)
	}
	_ = json.Valid(raw)
}
