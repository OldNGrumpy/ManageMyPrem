// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package baseline

import (
	"testing"

	"mmp/common/payload"
)

func TestEffective(t *testing.T) {
	a := payload.ClassBaseline{MaxAdvanceS: 100, MaxValidityS: payload.MaxValidity{Default: 50, Privileged: 40}, AllowStandingApprovals: true}
	b := payload.ClassBaseline{MaxAdvanceS: 80, MaxValidityS: payload.MaxValidity{Default: 60, Privileged: 30}, EnforceWindows: true, ApprovalRequiredForChange: true}
	bl := &payload.Baseline{Classes: map[string]payload.ClassBaseline{"a": a, "b": b}}

	l := Effective(bl, []string{"a", "b"})
	want := Limits{Known: true, Any: true, EnforceWindows: true, ApprovalRequiredForChange: true, AllowStandingApprovals: false,
		MaxAdvanceS: 80, MaxValidityDefault: 50, MaxValidityPrivileged: 30}
	if l != want {
		t.Fatalf("got %+v want %+v", l, want)
	}
	if l.MaxValidity("privileged") != 30 || l.MaxValidity("change") != 50 {
		t.Fatal("MaxValidity")
	}
	if l := Effective(bl, []string{"a"}); !l.Known || !l.AllowStandingApprovals || l.EnforceWindows {
		t.Fatalf("single class: %+v", l)
	}
	if l := Effective(bl, []string{"a", "missing"}); l.Known || !l.Any || l.MaxAdvanceS != 100 {
		t.Fatalf("missing class: %+v", l)
	}
	if l := Effective(nil, []string{"a"}); l.Known || l.Any {
		t.Fatalf("no baseline: %+v", l)
	}
	if l := Effective(bl, nil); l.Known || l.Any {
		t.Fatalf("no classes: %+v", l)
	}
}
