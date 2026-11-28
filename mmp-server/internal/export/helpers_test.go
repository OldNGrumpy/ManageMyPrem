// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package export_test

import (
	"crypto/ed25519"

	"mmp/common/canon"
	"mmp/common/envelope"
	"mmp/common/signer"
)

func canonDecode(b []byte, out any) error { return canon.Decode(b, out) }

func b64(s signer.Signer) string { return envelope.B64.EncodeToString(s.Public().(ed25519.PublicKey)) }
