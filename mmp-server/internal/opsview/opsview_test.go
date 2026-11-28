// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package opsview_test

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"mmp/common/payload"
	"mmp/server/internal/audit"
	"mmp/server/internal/db"
	"mmp/server/internal/fixture"
	"mmp/server/internal/jobs"
	"mmp/server/internal/opsview"
	"mmp/server/internal/scheduler"
	"mmp/server/internal/settings"
	"mmp/server/internal/standingstore"
)

// N298: the list and show views of standing approvals and schedules: effective state (pending, active, expired,
// revoked), signatures with user and time, quota used today, scope, the schedules and jobs using it; a schedule's
// task, targets, rule in words, next occurrence, last job, problem count and summary, its last problems in full and
// next five occurrences.
func TestViews(t *testing.T) {
	f := fixture.New(t)
	ctx := context.Background()
	now := time.Now()
	v := &opsview.Views{DB: f.DB, Now: func() time.Time { return now }}
	st := &standingstore.Store{DB: f.DB, InstallationID: f.Installation}
	row, _, err := st.Create(ctx, payload.StandingApproval{Tasks: []payload.StandingTask{{TaskID: "lab.uptime"}}, DeviceIDs: []string{f.DeviceID},
		MaxJobsPerDevicePerDay: 2, Purpose: "nightly uptime", ValidUntil: now.Unix() + 7*86400}, "admin:alice")
	if err != nil {
		t.Fatal(err)
	}
	sid := row.StandingID
	if _, err := scheduler.Put(ctx, f.DB, scheduler.Schedule{Name: "standing-one", TaskDigest: f.Tasks["lab.uptime"], RRule: "FREQ=DAILY;BYHOUR=2;BYMINUTE=10",
		TZ: "Europe/Stockholm", StandingID: sid, Rule: settings.Rule{DeviceIDs: []string{f.DeviceID}}}, "admin:alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := scheduler.Put(ctx, f.DB, scheduler.Schedule{Name: "plain", TaskDigest: f.Tasks["lab.uptime"], RRule: "FREQ=DAILY;BYHOUR=0,6,12,18",
		Rule: settings.Rule{DeviceIDs: []string{f.DeviceID}}}, "admin:alice"); err != nil {
		t.Fatal(err)
	}
	e := &scheduler.Engine{DB: f.DB, Creator: f.Creator, Now: time.Now}
	if _, err := e.Tick(ctx); err != nil {
		t.Fatal(err)
	}

	rs, err := v.Standing(ctx, "")
	if err != nil || len(rs) != 1 {
		t.Fatal(rs, err)
	}
	r := rs[0]
	if r.State != "pending" || r.Signatures != 0 || r.Required != 1 || r.Tasks[0] != "lab.uptime" || !strings.HasPrefix(r.Scope, "1 device(s) (") ||
		r.CreatedBy != "admin:alice" || r.MaxPerDay != 2 {
		t.Fatalf("row %+v", r)
	}
	if rs, _ := v.Standing(ctx, "active"); len(rs) != 0 {
		t.Fatal("state filter")
	}
	ss, err := v.Schedules(ctx)
	if err != nil || len(ss) != 2 {
		t.Fatal(ss, err)
	}
	plain, one := ss[0], ss[1]
	if one.Name != "standing-one" || one.When != "daily at 02:10 Europe/Stockholm" || one.StandingState != "pending" || one.Problems == 0 ||
		!strings.Contains(one.ProblemText, "E_STANDING") || one.Next == "" || one.LastJob != nil || one.Task != "lab.uptime 1.0.0" {
		t.Fatalf("standing schedule %+v", one)
	}
	if plain.LastJob == nil || plain.Problems != 0 || plain.When != "daily at 00:00, 06:00, 12:00 and 18:00 UTC" {
		t.Fatalf("plain schedule %+v", plain)
	}
	d, err := v.ScheduleShow(ctx, "standing-one")
	if err != nil || len(d.NextFive) != 5 || len(d.LastError) != one.Problems || !strings.Contains(d.LastError[0], "E_STANDING") {
		t.Fatalf("show %+v %v", d, err)
	}
	if _, err := v.ScheduleShow(ctx, "nope"); err != opsview.ErrNoSchedule {
		t.Fatal(err)
	}

	// Signed (as package approvals records it), with a job under it today.
	var uid string
	f.DB.QueryRow("SELECT user_id FROM users LIMIT 1").Scan(&uid)
	if uid == "" {
		uid = "01a00000-0000-7000-8000-0000000000aa"
		f.DB.Exec("INSERT INTO users (user_id, display_name, kind, state) VALUES (?, 'ada', 'local', 'active')", uid)
	}
	db.Tx(ctx, f.DB, func(tx *sql.Tx) error {
		tx.Exec("UPDATE standing_approvals SET state = 'active', approvers = JSON_ARRAY(?) WHERE standing_id = ?", uid, sid)
		return audit.Append(ctx, tx, "user:"+uid, "standing.sign", sid, map[string]any{"state": "active"})
	})
	jid, _, err := f.Creator.Create(ctx, jobs.Request{DeviceID: f.DeviceID, TaskDigest: f.Tasks["lab.uptime"], CreatedBy: "test"})
	if err != nil {
		t.Fatal(err)
	}
	f.DB.Exec("UPDATE jobs SET standing_id = ?, mode = 'standing' WHERE job_id = ?", sid, jid)
	sd, err := v.StandingShow(ctx, sid)
	if err != nil || sd.State != "active" || sd.Signatures != 1 || len(sd.SignedBy) != 1 || sd.SignedBy[0].UserID != uid || sd.SignedBy[0].User == "" ||
		!strings.HasSuffix(sd.SignedBy[0].At, "UTC") || sd.UsedToday != 1 || len(sd.RecentJobs) != 1 || len(sd.UsageDays) != 1 ||
		len(sd.Schedules) != 1 || sd.Schedules[0].Name != "standing-one" || len(sd.Windows) != 0 {
		t.Fatalf("standing show %+v %v", sd, err)
	}
	// Past its validity: expired; revoked: revoked.
	later := &opsview.Views{DB: f.DB, Now: func() time.Time { return now.Add(8 * 24 * time.Hour) }}
	if rs, _ := later.Standing(ctx, "expired"); len(rs) != 1 {
		t.Fatal("expired")
	}
	st.Revoke(ctx, sid, "admin:alice")
	if rs, _ := v.Standing(ctx, "revoked"); len(rs) != 1 {
		t.Fatal("revoked")
	}
}
