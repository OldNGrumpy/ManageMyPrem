// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package adminapi_test

import (
	"strings"
	"testing"
	"time"

	"mmp/common/devtrust"
	"mmp/common/payload"
	"mmp/common/testauthn"
	"mmp/server/internal/fixture"
	"mmp/server/internal/jobs"
)

// N297: an approval of a change job that can no longer start in a maintenance window before not_after is refused
// E_NO_WINDOW (the server's check, with the device's windows); while the window still fits it is accepted.
func TestApprovalNoWindow(t *testing.T) {
	var err error
	if ca, err = testauthn.NewTestCA(); err != nil {
		t.Fatal(err)
	}
	change := fixture.Script("lab.change", "true\n", "text")
	change.Risk = "change"
	w := newWorld(t, change)
	alice := w.user("alice", "both", "approver", "operator")
	w.policy(false, alice)
	now := time.Now().Unix()
	t0 := time.Unix(now+3*3600, 0).UTC().Truncate(time.Hour).Add(time.Hour)
	if t0.Hour() == 23 {
		t0 = t0.Add(time.Hour)
	}
	cls := devtrust.DefaultClass()
	cls.EnforceWindows, cls.ApprovalRequiredForChange = true, true
	cls.MaintenanceWindows = []payload.Window{{ID: "short", Days: []string{strings.ToLower(t0.Weekday().String()[:3])}, Start: t0.Format("15:04"),
		End: t0.Add(30 * time.Minute).Format("15:04"), TZ: "UTC"}}
	bl, _ := devtrust.Sign("BASELINE", w.f.Installation, payload.Baseline{BaselineVersion: 2, CreatedAt: now - 30,
		Classes: map[string]payload.ClassBaseline{"lab": cls}}, w.f.Keys.Root())
	w.f.Import(t, bl)
	mk := func(ref string) string {
		id, _, st, err := w.f.Creator.CreateWithState(w.ctx, jobs.Request{DeviceID: w.f.DeviceID, TaskDigest: w.f.Tasks["lab.change"],
			CreatedBy: "user:" + alice.id, OriginRef: ref})
		if err != nil || st != "awaiting_approval" {
			t.Fatalf("job: %v %s", err, st)
		}
		return id
	}
	late := mk("late")
	// The server sees the approval after the occurrence: refused, with the reason.
	w.api.Approvals.Now = func() time.Time { return t0.Add(31 * time.Minute) }
	if _, err := w.approve(alice, late, "approve"); code(err) != "E_NO_WINDOW" || !strings.Contains(err.Error(), "no window") {
		t.Errorf("approval after the window: %v", err)
	}
	w.api.Approvals.Now = nil
	ok := mk("ok")
	if r, err := w.approve(alice, ok, "approve"); err != nil || !r.Complete {
		t.Errorf("approval with the window ahead: %v %+v", err, r)
	}
}
