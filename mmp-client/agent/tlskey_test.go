// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows

package agent

import (
	"io"
	"log"
	"os"
	"path/filepath"
	"testing"
)

// Off Windows the agent's key stays a 0600 PEM file (N348); save and promoteKey move it between tls.next.* and tls.*,
// and a key reference left over from a CNG key is removed when a file key replaces it.
func TestTLSKeyFile(t *testing.T) {
	dir := t.TempDir()
	k, err := newTLSKey(nil, log.New(io.Discard, "", 0))
	if err != nil || k.ref != nil || len(k.pem) == 0 {
		t.Fatalf("new key: %v %+v", err, k)
	}
	os.WriteFile(filepath.Join(dir, "tls.keyref"), []byte(`{}`), 0o600)
	if err := k.save(dir, "tls.next"); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(filepath.Join(dir, "tls.next.key")); st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode())
	}
	if err := promoteKey(dir, "tls.next", "tls"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "tls.key")); err != nil {
		t.Error("tls.key missing after promote")
	}
	if _, err := os.Stat(filepath.Join(dir, "tls.keyref")); err == nil {
		t.Error("stale tls.keyref kept")
	}
}
