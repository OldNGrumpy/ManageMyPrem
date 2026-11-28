// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package secrets

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A fake systemd-creds: "encryption" prefixes the name, decryption checks and strips it.
func fake(t *testing.T, broken bool) {
	command = func(stdin []byte, args ...string) ([]byte, error) {
		name := ""
		for _, a := range args {
			if strings.HasPrefix(a, "--name=") {
				name = strings.TrimPrefix(a, "--name=")
			}
		}
		switch args[0] {
		case "encrypt":
			if !strings.Contains(strings.Join(args, " "), "--tpm2-pcrs=") {
				t.Error("encrypt without --tpm2-pcrs=")
			}
			return append([]byte("SEALED:"+name+":"), stdin...), nil
		case "decrypt":
			b, err := os.ReadFile(args[2])
			if err != nil {
				return nil, err
			}
			pre := []byte("SEALED:" + name + ":")
			if !bytes.HasPrefix(b, pre) {
				return nil, errors.New("wrong name")
			}
			if broken {
				return []byte("other"), nil
			}
			return b[len(pre):], nil
		}
		return nil, errors.New("unexpected")
	}
	t.Cleanup(func() { command = nil })
}

func TestSealRead(t *testing.T) {
	dir := t.TempDir()
	EncryptedDir, PlainDir = filepath.Join(dir, "enc"), filepath.Join(dir, "plain")
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	fake(t, false)
	p, err := Seal("mmp-job-key", []byte("ed25519:seed\n"), "auto")
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode())
	}
	if _, err := Seal("mmp-job-key", []byte("x"), "auto"); err == nil {
		t.Error("overwrote a sealed credential")
	}
	b, err := Read("mmp-job-key")
	if err != nil || string(b) != "ed25519:seed\n" {
		t.Fatalf("read %q %v", b, err)
	}
	// Inside a unit the credentials directory wins.
	cd := filepath.Join(dir, "creds")
	os.MkdirAll(cd, 0o700)
	os.WriteFile(filepath.Join(cd, "mmp-job-key"), []byte("from unit"), 0o600)
	t.Setenv("CREDENTIALS_DIRECTORY", cd)
	if b, _ := Read("mmp-job-key"); string(b) != "from unit" {
		t.Errorf("unit credential not preferred: %q", b)
	}
	for _, bad := range []string{"", "../x", "a/b", ".hidden"} {
		if _, err := Read(bad); err == nil {
			t.Errorf("name %q accepted", bad)
		}
		if _, err := Seal(bad, nil, "auto"); err == nil {
			t.Errorf("seal name %q accepted", bad)
		}
	}
	if _, err := Seal("x", []byte("y"), "none"); err == nil {
		t.Error("--with-key none accepted")
	}
	if _, err := Read("missing"); err == nil {
		t.Error("missing credential read")
	}
}

// A credential that doesn't decrypt back to the file is removed again.
func TestSealVerifies(t *testing.T) {
	dir := t.TempDir()
	EncryptedDir = filepath.Join(dir, "enc")
	fake(t, true)
	if _, err := Seal("mmp-device-ca-key", []byte("pem"), "host"); err == nil {
		t.Fatal("a credential that decrypts to other bytes was kept")
	}
	if _, err := os.Stat(filepath.Join(EncryptedDir, "mmp-device-ca-key")); err == nil {
		t.Error("bad credential left behind")
	}
}
