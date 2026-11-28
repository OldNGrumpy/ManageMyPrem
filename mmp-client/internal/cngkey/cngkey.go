// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package cngkey keeps the Windows agent's TLS key in CNG (LLD Client 2.2, N173, slice 12): an ECDSA P-256 machine
// key, non-exportable, in the Microsoft Platform Crypto Provider (the TPM) when it works, else in the Microsoft
// Software Key Storage Provider. The executor (LocalSystem) creates and deletes the keys, with a security
// descriptor that lets the MMPAgent service SID use its key; the agent opens it by name and signs with it
// (crypto.Signer, for the CSR and the TLS handshake). The private key never leaves the provider.
package cngkey

import (
	"encoding/json"
	"errors"
	"regexp"
)

// Providers and the key_storage value each gives (Common 5.13 STATUS.key_storage).
const (
	TPMProvider      = "Microsoft Platform Crypto Provider"
	SoftwareProvider = "Microsoft Software Key Storage Provider"
)

// Storage is the STATUS.key_storage value of a provider.
func Storage(provider string) string {
	if provider == TPMProvider {
		return "tpm"
	}
	return "software"
}

// Ref names a key: what the agent keeps in tls.keyref instead of a key file.
type Ref struct {
	Provider string `json:"provider"`
	Name     string `json:"name"`
	Storage  string `json:"storage"`
}

var nameRe = regexp.MustCompile(`^MMP-agent-[0-9a-f-]{36}$`)

// ValidName reports whether name is an agent key name the executor creates (MMP-agent-<uuid>); the executor
// deletes no other key.
func ValidName(name string) bool { return nameRe.MatchString(name) }

// ParseRef reads a tls.keyref file.
func ParseRef(b []byte) (*Ref, error) {
	var r Ref
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	if !ValidName(r.Name) || (r.Provider != TPMProvider && r.Provider != SoftwareProvider) {
		return nil, errors.New("cngkey: bad key reference")
	}
	return &r, nil
}

// ErrUnsupported: CNG keys exist on Windows only.
var ErrUnsupported = errors.New("cngkey: CNG keys exist on Windows only")
