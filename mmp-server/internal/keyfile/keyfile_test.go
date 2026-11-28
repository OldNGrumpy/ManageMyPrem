// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package keyfile

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var pass = []byte("correct horse battery")

func TestRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "root.key")
	f, err := Create(path, pass, "root 1", Fast)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
	if _, err := Create(path, pass, "again", Fast); err == nil {
		t.Fatal("overwrote an existing key file")
	}
	b, _ := os.ReadFile(path)
	if strings.Contains(string(b), "seed") || !strings.Contains(string(b), `"format": "mmp-sign-key/v1"`) {
		t.Fatal(string(b))
	}
	s, err := Unlock(path, pass)
	if err != nil {
		t.Fatal(err)
	}
	if s.KeyID() != f.KeyID || !s.Public().(ed25519.PublicKey).Equal(f.PublicKey()) {
		t.Fatal("key mismatch")
	}
	sig, _ := s.Sign([]byte("m"))
	if !ed25519.Verify(f.PublicKey().(ed25519.PublicKey), []byte("m"), sig) {
		t.Fatal("signature")
	}
	if _, err := Unlock(path, []byte("wrong horse battery")); !errors.Is(err, ErrPassphrase) {
		t.Fatal("wrong passphrase:", err)
	}
}

func TestWeakPassphrase(t *testing.T) {
	if _, err := Create(filepath.Join(t.TempDir(), "k"), []byte("short"), "", Fast); !errors.Is(err, ErrWeakPassphrase) {
		t.Fatal(err)
	}
}

// Every member is bound: editing the label, the KDF cost or the public key makes the file unusable.
func TestTamper(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "k")
	if _, err := Create(path, pass, "label", Fast); err != nil {
		t.Fatal(err)
	}
	other, _ := Seal(ed25519.NewKeyFromSeed(make([]byte, 32)), pass, "x", Fast)
	edits := map[string]func(m map[string]any){
		"label":  func(m map[string]any) { m["label"] = "evil" },
		"time":   func(m map[string]any) { m["created_at"] = 1.0 },
		"kdf t":  func(m map[string]any) { m["kdf"].(map[string]any)["t"] = 2.0 },
		"kdf m":  func(m map[string]any) { m["kdf"].(map[string]any)["m_kib"] = 1.0 },
		"pub":    func(m map[string]any) { m["pub"], m["key_id"] = other.Pub, other.KeyID },
		"key_id": func(m map[string]any) { m["key_id"] = other.KeyID },
		"format": func(m map[string]any) { m["format"] = "other" },
	}
	for name, edit := range edits {
		b, _ := os.ReadFile(path)
		var m map[string]any
		json.Unmarshal(b, &m)
		edit(m)
		b, _ = json.Marshal(m)
		p := filepath.Join(dir, "edited")
		os.WriteFile(p, b, 0o600)
		if _, err := Unlock(p, pass); err == nil {
			t.Errorf("%s: edited key file accepted", name)
		}
	}
}
