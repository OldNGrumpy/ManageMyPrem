// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package platform

import (
	"crypto/sha256"
	"encoding/hex"
)

// BootID is the Windows boot ID: "win-" and the first 32 hex digits of SHA-256(machineGUID ":" counter).
func BootID(machineGUID, counter string) string {
	h := sha256.Sum256([]byte(machineGUID + ":" + counter))
	return "win-" + hex.EncodeToString(h[:16])
}
