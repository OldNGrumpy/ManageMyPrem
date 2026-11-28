// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package platform

import "testing"

// TestBootID: the same counter on two machines gives two IDs (WS2022-HOST and WIN11-HOST both had BootId 20).
func TestBootID(t *testing.T) {
	a, b := BootID("guid-2022", "20"), BootID("guid-w11", "20")
	if a == b || a != BootID("guid-2022", "20") || len(a) != 36 || a == BootID("guid-2022", "21") {
		t.Fatal(a, b)
	}
}
