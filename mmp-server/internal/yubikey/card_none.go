// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows && !(linux && pcsc)

package yubikey

import "errors"

// PCSC is the PC/SC driver; this build has none (Linux: build mmp-sign with -tags pcsc, cgo and libpcsclite).
type PCSC struct{}

// Open always fails in this build.
func (PCSC) Open(uint32) (Card, error) {
	return nil, errors.New("yubikey: this mmp-sign has no PC/SC support (Windows has it; on Linux build with -tags pcsc and libpcsclite, and run pcscd)")
}
