// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package sign holds the executor key and signs executor-signed envelopes (LLD Client 5.8; Common 4, 5.13). Linux
// keeps an Ed25519 seed in a root-only 0600 file (systemd-creds sealing later). Windows holds an es256 key created
// non-exportable in the TPM through the CNG Microsoft Platform Crypto Provider (LLD Client 2.2, D3, W6;
// sign_windows.go).
package sign

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"strings"

	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/common/signer"
)

// Key is the executor key.
type Key struct {
	signer         signer.Signer
	pub            payload.ExecutorKey
	installationID string
}

// FromSigner wraps a signer whose public key is pub.
func FromSigner(s signer.Signer, pub payload.ExecutorKey, installationID string) *Key {
	return &Key{signer: s, pub: pub, installationID: installationID}
}

func ed25519Key(priv ed25519.PrivateKey, installationID string) *Key {
	pub := priv.Public().(ed25519.PublicKey)
	return &Key{signer: signer.Ed25519(priv), installationID: installationID,
		pub: payload.ExecutorKey{KeyID: ids.Ed25519KeyID(pub), Alg: "ed25519", Pub: envelope.B64.EncodeToString(pub)}}
}

// LoadOrCreate reads the key file, creating it (0600) at the first start (LLD Client 3).
func LoadOrCreate(path, installationID string) (*Key, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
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
		return ed25519Key(ed25519.NewKeyFromSeed(seed), installationID), nil
	}
	if err != nil {
		return nil, err
	}
	s := strings.TrimSpace(string(b))
	seed, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, "ed25519:"))
	if !strings.HasPrefix(s, "ed25519:") || err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("sign: bad executor key file")
	}
	return ed25519Key(ed25519.NewKeyFromSeed(seed), installationID), nil
}

// Public is the key as DEVICE_RECORD.executor_key (key_id, alg, pub).
func (k *Key) Public() payload.ExecutorKey { return k.pub }

// Sign builds and signs an envelope of typ over the canonical payload.
func (k *Key) Sign(typ string, p any) ([]byte, error) {
	env, err := envelope.New(typ, 1, k.installationID, p)
	if err != nil {
		return nil, err
	}
	if err := signer.SignEnvelope(env, k.signer); err != nil {
		return nil, err
	}
	return env.JSON()
}
