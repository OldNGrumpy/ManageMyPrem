// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package ids

import "testing"

func TestNewUUIDv7(t *testing.T) {
	seen := map[string]bool{}
	prev := ""
	for i := 0; i < 1000; i++ {
		u := NewUUIDv7()
		if !ValidUUIDv7(u) || seen[u] {
			t.Fatalf("bad or repeated UUIDv7 %q", u)
		}
		if u[:13] < prev[:min(13, len(prev))] {
			t.Fatalf("time prefix went backwards: %s after %s", u, prev)
		}
		seen[u], prev = true, u
	}
}
