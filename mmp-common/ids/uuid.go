// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package ids

import (
	"crypto/rand"
	"fmt"
	"time"
)

// NewUUIDv7 returns a new UUIDv7 (RFC 9562: 48-bit Unix milliseconds, version 7, variant 10, random rest) for job,
// run and device IDs (Common 3). Added for slice 1; the only function in ids that reads the clock and randomness,
// and no verification code calls it.
func NewUUIDv7() string {
	var b [16]byte
	if _, err := rand.Read(b[6:]); err != nil {
		panic(err)
	}
	ms := time.Now().UnixMilli()
	for i := 0; i < 6; i++ {
		b[i] = byte(ms >> (8 * (5 - i)))
	}
	b[6] = 0x70 | b[6]&0x0f
	b[8] = 0x80 | b[8]&0x3f
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
