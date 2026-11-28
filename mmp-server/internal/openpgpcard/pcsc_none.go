// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows && !(linux && pcsc)

package openpgpcard

import "errors"

// PCSC is the PC/SC driver; this build has none (Linux: build mmp-sign with -tags pcsc, cgo and libpcsclite).
type PCSC struct{}

// Open always fails in this build.
func (PCSC) Open(string) (*Card, error) {
	return nil, errors.New("openpgp card: this mmp-sign has no PC/SC support (Windows has it; on Linux build with -tags pcsc and libpcsclite, and run pcscd)")
}
