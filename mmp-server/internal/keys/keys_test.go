// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package keys

import (
	"os"
	"path/filepath"
	"testing"
)

// The job key loads from a systemd credential (N218) with the same key ID as its file, and the credential wins.
func TestOpenCredential(t *testing.T) {
	dir := t.TempDir()
	s, err := New(filepath.Join(dir, "job.key"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "job.key"))
	cd := filepath.Join(dir, "creds")
	os.MkdirAll(cd, 0o700)
	os.WriteFile(filepath.Join(cd, "mmp-job-key"), b, 0o600)
	t.Setenv("CREDENTIALS_DIRECTORY", cd)
	c, err := Open("/nonexistent", "mmp-job-key")
	if err != nil || c.KeyID() != s.KeyID() {
		t.Fatalf("credential: %v %v", c, err)
	}
	if f, err := Open(filepath.Join(dir, "job.key"), ""); err != nil || f.KeyID() != s.KeyID() {
		t.Fatalf("file: %v", err)
	}
	os.WriteFile(filepath.Join(cd, "bad"), []byte("ed25519:short"), 0o600)
	if _, err := Open("", "bad"); err == nil {
		t.Error("bad credential accepted")
	}
	if _, err := Open("", ""); err == nil {
		t.Error("no key configured accepted")
	}
	os.Chmod(filepath.Join(dir, "job.key"), 0o644)
	if _, err := Open(filepath.Join(dir, "job.key"), ""); err == nil {
		t.Error("group-readable key file accepted")
	}
}
