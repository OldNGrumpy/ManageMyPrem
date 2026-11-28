// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package signer is the key backend interface of mmp-sign (LLD Server 6.1, "mmp-sign key backends"): a Signer signs
// an envelope's signing input (Common 4.2) and names its key. The passphrase-protected key file (simple mode) is the
// first backend (mmp/server/internal/keyfile); a YubiKey (PIV or OpenPGP applet) is a later one behind the same
// interface. Ed25519 here wraps an in-memory key for tests and for the key file once it is unlocked.
package signer

import (
	"crypto"
	"crypto/ed25519"
	"errors"
	"fmt"

	"mmp/common/envelope"
	"mmp/common/ids"
)

// Signer is one signing key.
type Signer interface {
	// KeyID is the key ID as POLICY lists it (Common 4.3).
	KeyID() string
	// Alg is the envelope sig alg: "ed25519" (trust root and catalog signer keys, HLD 3.4) or "es256".
	Alg() string
	// Public is the public key.
	Public() crypto.PublicKey
	// Sign signs msg, the full signing input (not a hash). Ed25519 returns 64 bytes; es256 the fixed r || s form.
	Sign(msg []byte) ([]byte, error)
}

type edSigner struct {
	priv ed25519.PrivateKey
	id   string
}

// Ed25519 wraps an Ed25519 private key.
func Ed25519(priv ed25519.PrivateKey) Signer {
	return &edSigner{priv: priv, id: ids.Ed25519KeyID(priv.Public().(ed25519.PublicKey))}
}

func (s *edSigner) KeyID() string            { return s.id }
func (s *edSigner) Alg() string              { return "ed25519" }
func (s *edSigner) Public() crypto.PublicKey { return s.priv.Public() }
func (s *edSigner) Sign(msg []byte) ([]byte, error) {
	return ed25519.Sign(s.priv, msg), nil
}

// SignEnvelope appends s's signature over e's signing input. A second signature by the same key is refused: it
// would never count twice (Common 4.3).
func SignEnvelope(e *envelope.Envelope, s Signer) error {
	for _, sg := range e.Sigs {
		if sg.KeyID == s.KeyID() {
			return fmt.Errorf("signer: %s has already signed", s.KeyID())
		}
	}
	p, err := envelope.B64.DecodeString(e.Payload)
	if err != nil {
		return err
	}
	sig, err := s.Sign(envelope.SigInput(e.Type, e.Ver, e.InstallationID, p))
	if err != nil {
		return err
	}
	switch {
	case s.Alg() == "ed25519" && len(sig) != ed25519.SignatureSize, s.Alg() == "es256" && len(sig) != 64:
		return errors.New("signer: backend returned a signature of the wrong size")
	case s.Alg() != "ed25519" && s.Alg() != "es256":
		return errors.New("signer: unsupported alg " + s.Alg())
	}
	e.Sigs = append(e.Sigs, envelope.Sig{Alg: s.Alg(), KeyID: s.KeyID(), Sig: envelope.B64.EncodeToString(sig)})
	return nil
}
