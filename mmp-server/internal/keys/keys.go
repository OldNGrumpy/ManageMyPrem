// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package keys holds the server job key behind the Signer interface (LLD Server 3.3): an Ed25519 seed, read from a
// systemd credential sealed with systemd-creds (TPM2 and host key, or the host key alone; slice 12, N218) and
// decrypted into process memory at start, or from a 0600 file (containers, hosts without systemd-creds). PKCS#11
// signers come later.
package keys

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"

	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/server/internal/secrets"
)

// Signer is a server job key (JOB, SETTINGS, CANCEL).
type Signer interface {
	KeyID() string
	Alg() string
	Public() crypto.PublicKey
	// SignEnvelope adds this key's signature to env.
	SignEnvelope(env *envelope.Envelope) error
}

type fileSigner struct{ priv ed25519.PrivateKey }

func (s fileSigner) KeyID() string            { return ids.Ed25519KeyID(s.priv.Public().(ed25519.PublicKey)) }
func (s fileSigner) Alg() string              { return "ed25519" }
func (s fileSigner) Public() crypto.PublicKey { return s.priv.Public() }
func (s fileSigner) SignEnvelope(env *envelope.Envelope) error {
	return env.SignEd25519(s.priv)
}

// Load reads a job key file written by New: one line "ed25519:<base64url seed>".
func Load(path string) (Signer, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("keys: %s is readable by group or others", path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	defer secrets.Clear(b)
	return Parse(b)
}

// Parse reads the job key form "ed25519:<base64url seed>" (a file written by New, or the same bytes sealed as a
// credential).
func Parse(b []byte) (Signer, error) {
	s := strings.TrimSpace(string(b))
	seed, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, "ed25519:"))
	if !strings.HasPrefix(s, "ed25519:") || err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("keys: bad job key")
	}
	defer secrets.Clear(seed)
	return fileSigner{ed25519.NewKeyFromSeed(seed)}, nil
}

// Open loads the job key from the systemd credential when credential is set (N218), else from the file.
func Open(file, credential string) (Signer, error) {
	if credential != "" {
		b, err := secrets.Read(credential)
		if err != nil {
			return nil, err
		}
		defer secrets.Clear(b)
		s, err := Parse(b)
		if err != nil {
			return nil, fmt.Errorf("keys: credential %s: %w", credential, err)
		}
		return s, nil
	}
	if file == "" {
		return nil, errors.New("keys: no job key configured (keys.job_credential or keys.job)")
	}
	return Load(file)
}

// New writes a new Ed25519 job key file (mode 0600, refuses to overwrite).
func New(path string) (Signer, error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	if _, err := f.WriteString("ed25519:" + base64.RawURLEncoding.EncodeToString(seed) + "\n"); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	return fileSigner{ed25519.NewKeyFromSeed(seed)}, nil
}

// PolicyEntry is the POLICY.server_job_keys entry for s, valid from notBefore to notAfter.
func PolicyEntry(s Signer, notBefore, notAfter int64) payload.JobKey {
	return payload.JobKey{KeyID: s.KeyID(), Alg: s.Alg(), Pub: envelope.B64.EncodeToString(s.Public().(ed25519.PublicKey)),
		NotBefore: notBefore, NotAfter: notAfter}
}
