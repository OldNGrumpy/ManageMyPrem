// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package adminapi_test

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"mmp/common/payload"
	"mmp/common/testauthn"
	"mmp/server/internal/fixture"
	"mmp/server/internal/opsview"
	"mmp/server/internal/scheduler"
	"mmp/server/internal/settings"
	"mmp/server/internal/standingstore"
)

// N298: GET /admin/v1/standing-approvals[/{id}] and /schedules[/{id}] return the opsview rows and details to a
// signed-in operator; a user without the run permission is refused, an unknown ID is 404.
func TestOpsViews(t *testing.T) {
	var err error
	if ca, err = testauthn.NewTestCA(); err != nil {
		t.Fatal(err)
	}
	w := newWorld(t, fixture.Script("lab.x", "true\n", "text"))
	op := w.user("olle", "login", "operator")
	nobody := w.user("carol", "login")
	row, _, err := (&standingstore.Store{DB: w.f.DB, InstallationID: w.f.Installation}).Create(w.ctx, payload.StandingApproval{
		Tasks: []payload.StandingTask{{TaskID: "lab.uptime"}}, DeviceIDs: []string{w.f.DeviceID}, MaxJobsPerDevicePerDay: 1, Purpose: "api",
		ValidUntil: time.Now().Unix() + 86400}, "admin:test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scheduler.Put(w.ctx, w.f.DB, scheduler.Schedule{Name: "api-sched", TaskDigest: w.f.Tasks["lab.uptime"], RRule: "FREQ=WEEKLY;BYDAY=MO;BYHOUR=4",
		StandingID: row.StandingID, Rule: settings.Rule{DeviceIDs: []string{w.f.DeviceID}}}, "admin:test"); err != nil {
		t.Fatal(err)
	}
	get := func(session, path string, out any) int {
		req, _ := http.NewRequest("GET", w.srv.URL+"/admin/v1/"+path, nil)
		req.Header.Set("Authorization", "Bearer "+session)
		resp, err := w.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if out != nil && resp.StatusCode == 200 {
			json.NewDecoder(resp.Body).Decode(out)
		}
		return resp.StatusCode
	}
	var rows []opsview.StandingRow
	if c := get(op.c.Session, "standing-approvals?state=pending", &rows); c != 200 || len(rows) != 1 || rows[0].StandingID != row.StandingID {
		t.Fatalf("standing list: %d %+v", c, rows)
	}
	if c := get(op.c.Session, "standing-approvals?state=active", &rows); c != 200 || len(rows) != 0 {
		t.Fatalf("filtered: %d %+v", c, rows)
	}
	var sd opsview.StandingDetail
	if c := get(op.c.Session, "standing-approvals/"+row.StandingID, &sd); c != 200 || len(sd.Schedules) != 1 || sd.Purpose != "api" {
		t.Fatalf("standing show: %d %+v", c, sd)
	}
	var ss []opsview.ScheduleRow
	if c := get(op.c.Session, "schedules", &ss); c != 200 || len(ss) != 1 || ss[0].When != "weekly on Mon at 04:00 UTC" {
		t.Fatalf("schedules: %d %+v", c, ss)
	}
	var d opsview.ScheduleDetail
	if c := get(op.c.Session, "schedules/api-sched", &d); c != 200 || len(d.NextFive) != 5 {
		t.Fatalf("schedule show: %d %+v", c, d)
	}
	if c := get(op.c.Session, "schedules/nope", nil); c != 404 {
		t.Fatalf("unknown schedule: %d", c)
	}
	if c := get(op.c.Session, "standing-approvals/01a00000-0000-7000-8000-000000000000", nil); c != 404 {
		t.Fatalf("unknown standing approval: %d", c)
	}
	if c := get(nobody.c.Session, "schedules", nil); c != 403 {
		t.Fatalf("no run permission: %d", c)
	}
}
