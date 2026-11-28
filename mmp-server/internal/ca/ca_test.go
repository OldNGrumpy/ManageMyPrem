// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package ca

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Device certificate profile (8.3) and D32: ECDSA P-256 only (T54 for the issuing side).
func TestDeviceProfile(t *testing.T) {
	a, err := NewAuthority("test")
	if err != nil {
		t.Fatal(err)
	}
	id := "01928f3e-0000-7000-8000-0000000000d1"
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c, err := a.IssueDevice(&k.PublicKey, id)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := DeviceID(c); err != nil || got != id {
		t.Fatal(got, err)
	}
	if d := c.NotAfter.Sub(time.Now()); d < 29*24*time.Hour || d > 30*24*time.Hour+time.Minute {
		t.Fatalf("lifetime %v", d)
	}
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	for name, pub := range map[string]any{"ed25519": edPub, "rsa": &rk.PublicKey, "p384": &p384.PublicKey} {
		if _, err := a.IssueDevice(pub, id); err == nil {
			t.Errorf("%s key accepted", name)
		}
	}
	// A server certificate (no device SAN, no clientAuth) is not a device identity.
	sc, _ := a.IssueServer(&k.PublicKey, []string{"localhost"})
	if _, err := DeviceID(sc); err == nil {
		t.Fatal("server certificate taken as a device")
	}
}

// The device CA key loads from a systemd credential (N218), and only when it is the certificate's key.
func TestLoadAuthorityCredential(t *testing.T) {
	dir := t.TempDir()
	if err := InitPKI(dir, []string{"localhost"}); err != nil {
		t.Fatal(err)
	}
	cd := t.TempDir()
	b, _ := os.ReadFile(filepath.Join(dir, "device-ca.key"))
	os.WriteFile(filepath.Join(cd, "mmp-device-ca-key"), b, 0o600)
	other, _ := os.ReadFile(filepath.Join(dir, "tls-ca.key"))
	os.WriteFile(filepath.Join(cd, "wrong"), other, 0o600)
	t.Setenv("CREDENTIALS_DIRECTORY", cd)
	a, err := LoadAuthorityCredential(dir, "device-ca", "mmp-device-ca-key")
	if err != nil {
		t.Fatal(err)
	}
	f, _ := LoadAuthority(dir, "device-ca")
	if !a.Key.Equal(f.Key) {
		t.Error("credential key differs from the file")
	}
	if _, err := LoadAuthorityCredential(dir, "device-ca", "wrong"); err == nil {
		t.Error("another CA's key accepted")
	}
}
