// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package approval

import (
	"strings"
	"testing"

	"mmp/common/authz"
	"mmp/common/payload"
	"mmp/common/risk"
	"mmp/common/webauthn"
)

// N297: mmp-approve's own window check from the verified BASELINE (the classes' windows), shown and enforced by Build.
func TestJobWindow(t *testing.T) {
	const mon = 1795392000 // 2026-11-23 00:00 UTC, a Monday
	bl := &payload.Baseline{Classes: map[string]payload.ClassBaseline{"lab": {EnforceWindows: true, MaxAdvanceS: 7 * 86400,
		MaintenanceWindows: []payload.Window{{ID: "tue", Days: []string{"tue"}, Start: "10:00", End: "10:30", TZ: "UTC"}}}}}
	d := &authz.Decision{Job: payload.Job{JobID: "j", NotBefore: mon, NotAfter: mon + 86400 + 11*3600}, Task: &payload.Task{Kind: "script"}, Risk: risk.Change}
	if w := jobWindow(bl, []string{"lab"}, d, false, mon); !w.Applies || !w.Fits || w.Start != mon+86400+10*3600 {
		t.Errorf("fits: %+v", w)
	}
	w := jobWindow(bl, []string{"lab"}, d, false, mon+86400+10*3600+29*60) // 1 minute left, margin 60 s: still
	if !w.Fits {
		t.Errorf("last minute: %+v", w)
	}
	w = jobWindow(bl, []string{"lab"}, d, false, mon+86400+10*3600+31*60)
	if w.Fits || w.Start != mon+8*86400+10*3600 || !strings.Contains(w.next(), "next window opens") {
		t.Errorf("after the window: %+v", w)
	}
	v := &Verified{Bundle: &Bundle{InstallationID: "i", Kind: KindJob}, Policy: &payload.Policy{},
		Jobs: []VerifiedJob{{Job: d.Job, Task: &payload.Task{TaskID: "t"}, Window: w}}}
	v.Policy.Approvers = []webauthn.Approver{{UserID: "u", Roles: []string{"approve"}}}
	v.Policy.ApprovalRules.ApprovalMaxAgeS = 86400
	if _, _, err := v.Build("approve", "u", mon+86400+11*3600); err == nil || !strings.Contains(err.Error(), "E_NO_WINDOW") {
		t.Errorf("Build with no window: %v", err)
	}
	if w := jobWindow(bl, []string{"lab"}, d, true, mon+5*86400); w.Applies {
		t.Error("outside-window job checked")
	}
	d.Risk = risk.ReadOnly
	if w := jobWindow(bl, []string{"lab"}, d, false, mon+5*86400); w.Applies {
		t.Error("read-only job checked")
	}
	if !strings.Contains(v.Render(mon), "NO MAINTENANCE WINDOW") {
		t.Error("render doesn't flag the missing window")
	}
}
