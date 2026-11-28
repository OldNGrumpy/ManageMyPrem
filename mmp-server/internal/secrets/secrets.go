// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package secrets reads systemd credentials (LLD Server 3.3, 3.4): inside a unit from $CREDENTIALS_DIRECTORY
// (LoadCredentialEncrypted=, ImportCredential=), outside one (mmp-admin as root) by decrypting
// /etc/credstore.encrypted/<name> with systemd-creds, or from /etc/credstore/<name>. The OIDC client secrets
// (slice 11b, N324), the job key and the device CA key (slice 12, N218) come through here.
//
// Seal encrypts a file into /etc/credstore.encrypted/<name> with systemd-creds: sealed to the TPM2 and the host key
// when the host has a usable TPM2, to the host key otherwise (--with-key=auto), bound to no PCRs, so firmware and
// Secure Boot updates don't lock the server out (the slice-12 build notes, N345).
package secrets

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// EncryptedDir is where Seal writes and Read looks outside a unit.
var EncryptedDir = "/etc/credstore.encrypted"

// PlainDir is the unencrypted credential store (systemd's /etc/credstore).
var PlainDir = "/etc/credstore"

// command runs systemd-creds; tests replace it.
var command = func(stdin []byte, args ...string) ([]byte, error) {
	c := exec.Command("systemd-creds", args...)
	if stdin != nil {
		c.Stdin = bytes.NewReader(stdin)
	}
	var stderr bytes.Buffer
	c.Stderr = &stderr
	out, err := c.Output()
	if err != nil {
		return nil, fmt.Errorf("systemd-creds %s: %v: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// ValidName reports whether name can be a credential name (no path separators, not hidden).
func ValidName(name string) bool {
	return name != "" && !strings.ContainsAny(name, "/\\") && name[0] != '.' && len(name) <= 128
}

// Read returns the credential's bytes. Callers keep the result in memory only and clear it when done.
func Read(name string) ([]byte, error) {
	if !ValidName(name) {
		return nil, fmt.Errorf("secrets: credential name %q", name)
	}
	if dir := os.Getenv("CREDENTIALS_DIRECTORY"); dir != "" {
		if b, err := os.ReadFile(filepath.Join(dir, name)); err == nil {
			return b, nil
		}
	}
	for _, enc := range []string{filepath.Join(EncryptedDir, name), filepath.Join(EncryptedDir, name+".cred")} {
		if _, err := os.Stat(enc); err == nil {
			return command(nil, "decrypt", "--name="+name, enc, "-")
		}
	}
	if b, err := os.ReadFile(filepath.Join(PlainDir, name)); err == nil {
		return b, nil
	}
	return nil, fmt.Errorf("secrets: credential %s not found ($CREDENTIALS_DIRECTORY, %s/%s, %s/%s)", name, EncryptedDir, name, PlainDir, name)
}

// HasTPM2 reports whether systemd can use a TPM2 on this host (systemd-analyze has-tpm2 says "yes").
func HasTPM2() bool {
	out, err := exec.Command("systemd-analyze", "has-tpm2").Output()
	return err == nil && strings.HasPrefix(strings.TrimSpace(string(out)), "yes")
}

// Seal encrypts plain into EncryptedDir/name (0600, refuses to overwrite) with the given --with-key (auto, host,
// tpm2, host+tpm2) and no PCR binding, then decrypts it again and compares, so a credential that can't be read
// back is never left behind. It returns the path.
func Seal(name string, plain []byte, withKey string) (string, error) {
	if !ValidName(name) {
		return "", fmt.Errorf("secrets: credential name %q", name)
	}
	switch withKey {
	case "auto", "host", "tpm2", "host+tpm2":
	default:
		return "", fmt.Errorf("secrets: --with-key %q (auto, host, tpm2, host+tpm2)", withKey)
	}
	if err := os.MkdirAll(EncryptedDir, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(EncryptedDir, name)
	if _, err := os.Stat(path); err == nil {
		return "", fmt.Errorf("secrets: %s exists; refusing to overwrite", path)
	}
	enc, err := command(plain, "encrypt", "--name="+name, "--with-key="+withKey, "--tpm2-pcrs=", "-", "-")
	if err != nil {
		return "", err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	if _, err := f.Write(enc); err != nil {
		f.Close()
		os.Remove(path)
		return "", err
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return "", err
	}
	back, err := command(nil, "decrypt", "--name="+name, path, "-")
	if err != nil || !bytes.Equal(back, plain) {
		os.Remove(path)
		if err == nil {
			err = errors.New("decrypted credential differs from the file")
		}
		return "", fmt.Errorf("secrets: %s doesn't decrypt back: %w", path, err)
	}
	Clear(back)
	return path, nil
}

// Clear overwrites b with zeros.
func Clear(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
