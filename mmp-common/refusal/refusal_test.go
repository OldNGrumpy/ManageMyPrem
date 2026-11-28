// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package refusal

import "testing"

func TestCodes(t *testing.T) {
	seen := map[Code]bool{}
	for _, c := range All {
		if !WellFormed(c) {
			t.Errorf("%q doesn't match E_[A-Z_]+", c)
		}
		if seen[c] {
			t.Errorf("%q listed twice", c)
		}
		seen[c] = true
	}
	if len(All) != 47 { // 45 + E_AFTER_JOB, E_NO_WINDOW (slice 12)
		t.Errorf("Common 12 has 47 codes, All has %d", len(All))
	}
	if Known(OK) || Known("E_NOPE") || !Known(Window) {
		t.Error("Known")
	}
}
