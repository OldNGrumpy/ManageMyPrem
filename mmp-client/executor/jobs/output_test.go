// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package jobs

import (
	"bytes"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestBudgets(t *testing.T) {
	for _, c := range []struct{ no, ne, ao, ae int }{
		{10, 10, 10, 10},
		{1 << 20, 10, OutputCap - 10, 10},                // unused budget goes to the busy stream
		{10, 1 << 20, 10, OutputCap - 10},                //
		{1 << 20, 1 << 20, OutputCap / 2, OutputCap / 2}, // both busy: half each (≥ 64 KiB)
	} {
		ao, ae := budgets(c.no, c.ne, OutputCap)
		if ao != c.ao || ae != c.ae || ao+ae > OutputCap {
			t.Errorf("budgets(%d, %d) = %d, %d", c.no, c.ne, ao, ae)
		}
	}
}

// Worst-case output (T55): invalid UTF-8 and control characters on both streams stay within the raw cap, keep
// head and tail, set the flags and decode to valid UTF-8 whose lower bound (bytes − 2 per U+FFFD) is within the cap.
func TestCapOutputWorstCase(t *testing.T) {
	junk := bytes.Repeat([]byte{0xff, 0x01, 'a', 0xc3}, 1<<19) // 2 MiB
	junk[0], junk[len(junk)-1] = 'H', 'T'
	o, e, ot, et := capOutput(junk, junk, OutputCap)
	if !ot || !et || !utf8.ValidString(o) || !utf8.ValidString(e) {
		t.Fatal("flags or UTF-8")
	}
	lower := func(s string) int { return len(s) - 2*strings.Count(s, "�") }
	if lower(o)+lower(e) > OutputCap {
		t.Fatalf("lower bound %d over the cap", lower(o)+lower(e))
	}
	if o[0] != 'H' || o[len(o)-1] != 'T' || !strings.Contains(o, "bytes omitted") {
		t.Fatal("head, tail or marker missing")
	}
	if o2, _, ot2, _ := capOutput([]byte("short"), nil, OutputCap); o2 != "short" || ot2 {
		t.Fatal("short output changed")
	}
}

func TestInterpreterPerOS(t *testing.T) {
	for _, c := range []struct {
		goos, interp string
		ok           bool
	}{{"linux", "bash", true}, {"linux", "sh", true}, {"linux", "powershell", false},
		{"windows", "powershell", true}, {"windows", "bash", false}, {"windows", "sh", false}} {
		if interpreterOK(c.goos, c.interp) != c.ok {
			t.Errorf("%s %s: want %v", c.goos, c.interp, c.ok)
		}
	}
}
