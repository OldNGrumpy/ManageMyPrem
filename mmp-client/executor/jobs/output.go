// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package jobs

import (
	"fmt"
	"strings"
)

// Output caps (Common 5.4.3, D33, R216, N103).
const (
	OutputCap    = 768 << 10 // stdout + stderr, raw
	StreamMin    = 64 << 10  // each stream's guaranteed share
	ResultEnvCap = 2560 << 10
)

// budgets splits a total raw budget between the streams: each gets up to half (at least StreamMin of the total
// cap), and what one doesn't use goes to the other.
func budgets(no, ne, total int) (int, int) {
	half := total / 2
	ao, ae := min(no, half), min(ne, half)
	left := total - ao - ae
	if no > ao {
		x := min(left, no-ao)
		ao += x
		left -= x
	}
	if ne > ae {
		ae += min(left, ne-ae)
	}
	return ao, ae
}

// headTail keeps the head and the tail of b within n bytes, with a marker line between them that counts inside n.
func headTail(b []byte, n int) ([]byte, bool) {
	if len(b) <= n {
		return b, false
	}
	marker := []byte(fmt.Sprintf("\n[mmp: %d bytes omitted]\n", len(b)-n))
	if n <= len(marker) {
		return b[:n], true
	}
	keep := n - len(marker)
	head := keep / 2
	tail := keep - head
	out := make([]byte, 0, n)
	out = append(out, b[:head]...)
	out = append(out, marker...)
	out = append(out, b[len(b)-tail:]...)
	return out, true
}

// capOutput applies the caps to both streams and decodes them as UTF-8 with U+FFFD for invalid sequences.
func capOutput(stdout, stderr []byte, total int) (o, e string, ot, et bool) {
	ao, ae := budgets(len(stdout), len(stderr), total)
	ob, ot := headTail(stdout, ao)
	eb, et := headTail(stderr, ae)
	return strings.ToValidUTF8(string(ob), "�"), strings.ToValidUTF8(string(eb), "�"), ot, et
}
