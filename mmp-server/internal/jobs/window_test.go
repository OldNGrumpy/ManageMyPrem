// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package jobs_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"mmp/common/devtrust"
	"mmp/common/payload"
	"mmp/common/refusal"
	"mmp/server/internal/fixture"
	"mmp/server/internal/jobs"
)

// N297: a change job on a device whose class enforces windows. A user's job is planned to reach the next window;
// a job that can't (a schedule's, or a margin longer than the window) is refused E_NO_WINDOW; CheckWindow says
// whether a stored job still fits at a later time, as the approval check asks.
func TestWindowPlanning(t *testing.T) {
	ch := fixture.Script("lab.change", "true", "text")
	ch.Risk = "change"
	f := fixture.New(t, ch)
	ctx := context.Background()
	now := time.Now().Unix()
	// One 30-minute window, opening on the full hour at least three hours ahead (never across midnight).
	t0 := time.Unix(now+3*3600, 0).UTC().Truncate(time.Hour).Add(time.Hour)
	if t0.Hour() == 23 {
		t0 = t0.Add(time.Hour)
	}
	day := strings.ToLower(t0.Weekday().String()[:3])
	w := payload.Window{ID: "short", Days: []string{day}, Start: t0.Format("15:04"), End: t0.Add(30 * time.Minute).Format("15:04"), TZ: "UTC"}
	cls := devtrust.DefaultClass()
	cls.EnforceWindows, cls.MaintenanceWindows = true, []payload.Window{w}
	bl, _ := f.Keys.Baseline(2, now-30, map[string]payload.ClassBaseline{"lab": cls})
	f.Import(t, bl)

	id, _, state, err := f.Creator.CreateWithState(ctx, jobs.Request{DeviceID: f.DeviceID, TaskDigest: f.Tasks["lab.change"], CreatedBy: "test"})
	if err != nil || state != "ready" {
		t.Fatalf("user job: %v %s", err, state)
	}
	var nb, na int64
	var env []byte
	f.DB.QueryRow("SELECT not_before, not_after, envelope FROM jobs WHERE job_id = ?", id).Scan(&nb, &na, &env)
	// Next scans in minute steps from not_before, so the occurrence's edges are within a minute of the window's.
	if end := t0.Add(30 * time.Minute).Unix(); nb < now || nb > now+5 || na < end || na >= end+60 {
		t.Errorf("planned %d..%d, want not_before now and not_after %s", nb, na, t0.Add(30*time.Minute))
	}
	ws, err := jobs.CheckWindow(ctx, f.DB, f.Installation, env, false, now)
	if err != nil || !ws.Applies || !ws.Fits || ws.Start < t0.Unix() || ws.Start >= t0.Unix()+60 {
		t.Errorf("window status now: %+v %v", ws, err)
	}
	// Seen after the occurrence: no window before not_after (the approval would be refused E_NO_WINDOW).
	ws, _ = jobs.CheckWindow(ctx, f.DB, f.Installation, env, false, t0.Add(31*time.Minute).Unix())
	if ws.Fits || !strings.Contains(ws.String(), "no window") {
		t.Errorf("window status later: %+v %s", ws, ws)
	}
	// The outside-window option: no planning, approval mode.
	_, _, state, err = f.Creator.CreateWithState(ctx, jobs.Request{DeviceID: f.DeviceID, TaskDigest: f.Tasks["lab.change"], CreatedBy: "test",
		OutsideWindow: true, OriginRef: "ow"})
	if err != nil || state != "awaiting_approval" {
		t.Errorf("outside-window job: %v %s", err, state)
	}
	// A read-only task isn't restricted.
	if _, _, err := f.Creator.Create(ctx, jobs.Request{DeviceID: f.DeviceID, TaskDigest: f.Tasks["lab.uptime"], CreatedBy: "test"}); err != nil {
		t.Errorf("read-only job: %v", err)
	}
	// A schedule's job isn't moved: one that can't fit is refused.
	var re *jobs.RefusedError
	_, _, err = f.Creator.Create(ctx, jobs.Request{DeviceID: f.DeviceID, TaskDigest: f.Tasks["lab.change"], CreatedBy: "schedule:x", Origin: "schedule",
		OriginRef: "sched-1"})
	if !errors.As(err, &re) || re.Code != refusal.NoWindow {
		t.Errorf("schedule job outside the window: %v", err)
	}
	// The only window more than max_advance_s (3 days) ahead: nothing fits, also for a user's job.
	far := strings.ToLower(time.Unix(now+5*86400, 0).UTC().Weekday().String()[:3])
	cls.MaintenanceWindows = []payload.Window{{ID: "far", Days: []string{far}, Start: "10:00", End: "11:00", TZ: "UTC"}}
	bl, _ = f.Keys.Baseline(3, now-20, map[string]payload.ClassBaseline{"lab": cls})
	f.Import(t, bl)
	_, _, err = f.Creator.Create(ctx, jobs.Request{DeviceID: f.DeviceID, TaskDigest: f.Tasks["lab.change"], CreatedBy: "test", OriginRef: "m"})
	if !errors.As(err, &re) || re.Code != refusal.NoWindow {
		t.Errorf("window beyond max_advance_s: %v", err)
	}
}
