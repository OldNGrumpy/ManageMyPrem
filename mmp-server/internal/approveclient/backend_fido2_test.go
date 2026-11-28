// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build linux && cgo && fido2

package approveclient

import (
	"strings"
	"testing"
)

// Without hardware: the cgo binding loads libfido2, finds no authenticator, and says so.
func TestFido2NoDevice(t *testing.T) {
	b, err := Open("fido2", Options{NoPIN: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Assert("mmp.example.test", ClientData("webauthn.get", make([]byte, 32)), [][]byte{{1, 2, 3}}); err == nil ||
		!strings.Contains(err.Error(), "no FIDO2 authenticator") && !strings.Contains(err.Error(), "fido_dev_info_manifest") {
		t.Fatalf("no device: %v", err)
	}
	if _, err := attestationObject("tpm", nil, nil, nil, -7); err == nil {
		t.Fatal("tpm rebuilt")
	}
	if ao, err := attestationObject("packed", []byte{1}, []byte{2}, nil, -8); err != nil || len(ao) == 0 {
		t.Fatal(err)
	}
}
