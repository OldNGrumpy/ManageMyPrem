// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package approveclient is mmp-approve's machinery (HLD 3.4.5, LLD Common 6.3, Server 7.4, 8.1, 8.4): the admin API
// client, and the authenticator backends that sign client data mmp-approve built itself with origin
// "mmp-approve:":
//
//   - windows: the Windows WebAuthn API (webauthn.dll) through syscalls, no cgo (backend_windows.go);
//   - fido2: libfido2 1.x through cgo, Linux, only with the build tag fido2 (backend_fido2.go, the slice-2b build notes);
//   - soft: the TEST-ONLY software authenticator of mmp/common/testauthn, only with the build tag mmptest.
//
// Everything else builds with CGO_ENABLED=0.
package approveclient

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"mmp/common/webauthn"
)

// Origin is mmp-approve's client data origin (Common 6.3).
const Origin = "mmp-approve:"

// Assertion is what an authenticator returns for a get() ceremony.
type Assertion struct {
	CredentialID, AuthenticatorData, Signature, UserHandle []byte
}

// Attestation is what an authenticator returns for a create() ceremony.
type Attestation struct {
	CredentialID, AttestationObject []byte
}

// User is the user entity of a registration.
type User struct {
	ID                []byte
	Name, DisplayName string
}

// Backend is one authenticator platform.
type Backend interface {
	Name() string
	// Assert signs clientDataJSON (its SHA-256 goes to the authenticator) for rpID with one of the allowed credentials,
	// requiring user verification.
	Assert(rpID string, clientDataJSON []byte, allow [][]byte) (*Assertion, error)
	// Create registers a non-discoverable credential with user verification and direct attestation.
	Create(rpID, rpName string, user User, clientDataJSON []byte, algs []int, exclude [][]byte) (*Attestation, error)
}

// Options configure a backend.
type Options struct {
	Device   string                              // fido2: hidraw path; empty = the first authenticator found
	SoftFile string                              // soft: the authenticator file
	NoPIN    bool                                // fido2: the authenticator verifies the user itself (no PIN prompt)
	PIN      func(prompt string) ([]byte, error) // fido2: reads the PIN
}

var backends = map[string]func(Options) (Backend, error){}

func register(name string, f func(Options) (Backend, error)) { backends[name] = f }

// Backends lists the backends this build has.
func Backends() []string {
	var out []string
	for n := range backends {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Open returns the named backend.
func Open(name string, o Options) (Backend, error) {
	f, ok := backends[name]
	if !ok {
		return nil, fmt.Errorf("approveclient: backend %q not in this build (have %v)", name, Backends())
	}
	return f(o)
}

// ClientData builds the client data JSON mmp-approve signs (Common 6.3): type, the base64url challenge it computed
// itself, origin "mmp-approve:".
func ClientData(typ string, challenge []byte) []byte {
	b, _ := json.Marshal(struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
		Origin    string `json:"origin"`
	}{typ, webauthn.B64.EncodeToString(challenge), Origin})
	return b
}

// unwrapBytes removes a CBOR byte string header (libfido2 1.x returns authenticator data CBOR-wrapped).
func unwrapBytes(b []byte) ([]byte, error) {
	if len(b) == 0 || b[0]>>5 != 2 {
		return b, nil // already raw
	}
	n, hl := uint64(b[0]&0x1f), 1
	switch {
	case n < 24:
	case n == 24 && len(b) >= 2:
		n, hl = uint64(b[1]), 2
	case n == 25 && len(b) >= 3:
		n, hl = uint64(b[1])<<8|uint64(b[2]), 3
	case n == 26 && len(b) >= 5:
		n, hl = uint64(b[1])<<24|uint64(b[2])<<16|uint64(b[3])<<8|uint64(b[4]), 5
	default:
		return nil, errors.New("approveclient: bad CBOR byte string")
	}
	if uint64(len(b)-hl) != n {
		return nil, errors.New("approveclient: CBOR byte string length mismatch")
	}
	return b[hl:], nil
}
