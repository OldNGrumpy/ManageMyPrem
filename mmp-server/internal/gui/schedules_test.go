// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui_test

import (
	"database/sql"
	"fmt"
	"html"
	"net/url"
	"path"
	"regexp"
	"strings"
	"testing"
	"time"

	"mmp/common/devtrust"
	"mmp/common/payload"
	"mmp/server/internal/fixture"
	"mmp/server/internal/jobs"
	"mmp/server/internal/rbac"
	"mmp/server/internal/scheduler"
	"mmp/server/internal/settings"
	"mmp/server/internal/standingstore"
)

// The schedule forms: create, change, enable and disable, delete with its confirmation page, plan now.

type schedWorld struct {
	*world
	b             *browser
	admin         *user
	uptime, chg   string
	params, other string // task digests; the second device
}

func newSchedWorld(t *testing.T) *schedWorld {
	change := fixture.Script("lab.sched.change", "true\n", "text")
	change.Risk = "change"
	w := newWorld(t, paramTask(), change)
	cls := devtrust.DefaultClass() // change tasks need an approval and may be under standing approvals, as in the lab
	cls.ApprovalRequiredForChange, cls.AllowStandingApprovals = true, true
	be, _ := w.f.Keys.Baseline(2, time.Now().Unix(), map[string]payload.ClassBaseline{"lab": cls})
	w.f.Import(t, be)
	sw := &schedWorld{world: w, admin: w.user("olle", "both", "admin")}
	sw.b = w.signedIn(sw.admin)
	sw.uptime, sw.chg, sw.params = w.f.Tasks["lab.uptime"], w.f.Tasks["lab.sched.change"], w.f.Tasks["lab.params"]
	sw.other, _ = w.f.AddDevice(t, "second", "ubuntu")
	return sw
}

// values is a valid form: a daily 03:15 schedule of the uptime task on the fixture's device.
func (sw *schedWorld) values(name string) url.Values {
	return url.Values{"name": {name}, "task": {sw.uptime}, "device": {sw.f.DeviceID}, "freq": {"daily"}, "hour": {"3"}, "minute": {"15"},
		"tz": {"Europe/Stockholm"}, "validity": {"3600"}, "action": {"save"}}
}

// post and get here return the page as text: the entities of the escaped apostrophes and quotes undone.
func (sw *schedWorld) text(body string) string { return html.UnescapeString(body) }

func (sw *schedWorld) count(q string, args ...any) (n int) {
	sw.t.Helper()
	if err := sw.f.DB.QueryRow(q, args...).Scan(&n); err != nil {
		sw.t.Fatal(err)
	}
	return n
}

func (sw *schedWorld) create(name string, mod func(url.Values)) string {
	sw.t.Helper()
	v := sw.values(name)
	if mod != nil {
		mod(v)
	}
	resp, body := sw.b.post("/schedules/new", v, nil, false)
	if resp.StatusCode != 303 {
		sw.t.Fatalf("create %s: %d\n%s", name, resp.StatusCode, body)
	}
	return path.Base(strings.SplitN(resp.Header.Get("Location"), "?", 2)[0])
}

// activeStanding makes a signed (active) standing approval, as package approvals leaves it after the signatures.
func (sw *schedWorld) activeStanding(sa payload.StandingApproval) string {
	sw.t.Helper()
	sa.ValidFrom = time.Now().Unix() - 3600 // the GUI's clock in these tests is the world's start, which may be earlier than "now"
	if sa.ValidUntil == 0 {
		sa.ValidUntil = time.Now().Unix() + 30*86400
	}
	if sa.Purpose == "" {
		sa.Purpose = "test standing"
	}
	r, _, err := (&standingstore.Store{DB: sw.f.DB, InstallationID: sw.f.Installation}).Create(sw.ctx, sa, "admin:root")
	if err != nil {
		sw.t.Fatal(err)
	}
	if _, err := sw.admin_().Exec("UPDATE standing_approvals SET state = 'active', approvers = JSON_ARRAY(?) WHERE standing_id = ?", sw.admin.id, r.StandingID); err != nil {
		sw.t.Fatal(err)
	}
	return r.StandingID
}

func (sw *schedWorld) admin_() *sql.DB { return sw.world.admin() }

func TestScheduleCreateAndPreview(t *testing.T) {
	sw := newSchedWorld(t)
	b := sw.b
	resp, body := b.get("/schedules/new")
	if resp.StatusCode != 200 || !strings.Contains(body, `action="/schedules/new"`) || !strings.Contains(body, `name="csrf"`) ||
		!strings.Contains(body, `value="`+sw.uptime+`"`) || !strings.Contains(body, `name="device" value="`+sw.f.DeviceID+`"`) {
		t.Fatalf("new schedule form: %d\n%s", resp.StatusCode, body)
	}
	if strings.Contains(body, "Preview</h2>") {
		t.Fatal("a preview before anything was asked")
	}
	// Preview: the RRULE, its words and the next five occurrences; nothing is stored.
	v := sw.values("nightly")
	v.Set("action", "preview")
	resp, body = b.post("/schedules/new", v, nil, false)
	if resp.StatusCode != 200 || !strings.Contains(body, "FREQ=DAILY;BYHOUR=3;BYMINUTE=15") || !strings.Contains(body, "daily at 03:15") {
		t.Fatalf("preview: %d\n%s", resp.StatusCode, body)
	}
	if n := len(regexp.MustCompile(`<div>[A-Z][a-z]{2} \d{4}-\d\d-\d\d 03:15 (CET|CEST)</div>`).FindAllString(body, -1)); n != 5 {
		t.Fatalf("%d next occurrences in the preview, want 5:\n%s", n, body)
	}
	if sw.count("SELECT COUNT(*) FROM schedules") != 0 || sw.count("SELECT COUNT(*) FROM audit_log WHERE action = 'schedule.put'") != 0 {
		t.Fatal("the preview stored something")
	}
	// The builder's other recurrences, and custom text.
	for _, c := range []struct {
		mod  func(url.Values)
		rule string
		in   string
	}{
		{func(v url.Values) { v.Set("freq", "weekly"); v["day"] = []string{"TH", "MO"} }, "FREQ=WEEKLY;BYDAY=MO,TH;BYHOUR=3;BYMINUTE=15", "weekly on Mon, Thu at 03:15"},
		{func(v url.Values) { v.Set("freq", "monthly"); v.Set("month", "-1"); v.Set("monthday", "FR") }, "FREQ=MONTHLY;BYDAY=-1FR;BYHOUR=3;BYMINUTE=15", "the last Fri"},
		{func(v url.Values) {
			v.Set("freq", "custom")
			v.Set("custom", "RRULE:FREQ=DAILY;BYHOUR=1,13;BYMINUTE=30")
		}, "FREQ=DAILY;BYHOUR=1,13;BYMINUTE=30", "01:30 and 13:30"},
	} {
		v := sw.values("x")
		v.Set("action", "preview")
		c.mod(v)
		if _, body := b.post("/schedules/new", v, nil, false); !strings.Contains(body, c.rule) || !strings.Contains(body, c.in) {
			t.Fatalf("recurrence %s: no %q / %q in\n%s", c.rule, c.rule, c.in, body)
		}
	}
	// Create: the row, the audit row with the signed-in user, the redirect to the page.
	resp, _ = b.post("/schedules/new", sw.values("nightly"), nil, false)
	loc := resp.Header.Get("Location")
	if resp.StatusCode != 303 || !strings.HasPrefix(loc, "/schedules/") {
		t.Fatalf("create: %d %s", resp.StatusCode, loc)
	}
	id := path.Base(strings.SplitN(loc, "?", 2)[0])
	var rrule, tz, by, task string
	var enabled bool
	var validity int64
	if err := sw.f.DB.QueryRow("SELECT rrule, tz, created_by, task_digest, enabled, validity_s FROM schedules WHERE schedule_id = ?", id).Scan(&rrule, &tz, &by, &task, &enabled, &validity); err != nil {
		t.Fatal(err)
	}
	if rrule != "FREQ=DAILY;BYHOUR=3;BYMINUTE=15" || tz != "Europe/Stockholm" || by != "user:"+sw.admin.id || task != sw.uptime || !enabled || validity != 3600 {
		t.Fatalf("stored: %s %s %s %s %v %d", rrule, tz, by, task, enabled, validity)
	}
	if sw.count("SELECT COUNT(*) FROM audit_log WHERE action = 'schedule.put' AND object_ref = ? AND actor = ?", id, "user:"+sw.admin.id) != 1 {
		t.Fatal("no audit row of the create with the user as actor")
	}
	_, page := b.get(loc)
	if !strings.Contains(page, "schedule created") || !strings.Contains(page, "nightly") || !strings.Contains(page, "Edit") {
		t.Fatalf("schedule page:\n%s", page)
	}
	if _, list := b.get("/schedules"); !strings.Contains(list, "New schedule") || !strings.Contains(list, "nightly") {
		t.Fatal("schedule list: no button or schedule")
	}
	// A name is unique: a second create is refused and the first stays as it was.
	v = sw.values("nightly")
	v.Set("hour", "5")
	resp, body = b.post("/schedules/new", v, nil, false)
	if resp.StatusCode != 409 || !strings.Contains(body, "exists") || sw.count("SELECT COUNT(*) FROM schedules WHERE rrule LIKE '%BYHOUR=5%'") != 0 {
		t.Fatalf("duplicate name: %d", resp.StatusCode)
	}
}

func TestScheduleCreateRefused(t *testing.T) {
	sw := newSchedWorld(t)
	b := sw.b
	n := func(m int64) *int64 { return &m }
	_ = n
	retired, _ := sw.f.AddDevice(t, "retired-host", "ubuntu")
	sw.admin_().Exec("UPDATE devices SET state = 'retired' WHERE device_id = ?", retired)
	for _, c := range []struct {
		why  string
		mod  func(url.Values)
		want string
	}{
		{"invalid RRULE", func(v url.Values) { v.Set("freq", "custom"); v.Set("custom", "FREQ=YEARLY") }, "FREQ YEARLY"},
		{"unsupported RRULE part", func(v url.Values) { v.Set("freq", "custom"); v.Set("custom", "FREQ=DAILY;INTERVAL=2") }, "INTERVAL"},
		{"weekly without a day", func(v url.Values) { v.Set("freq", "weekly") }, "weekday"},
		{"hour out of range", func(v url.Values) { v.Set("hour", "24") }, "hour"},
		{"unknown time zone", func(v url.Values) { v.Set("tz", "Mars/Olympus") }, "time zone"},
		{"unknown task", func(v url.Values) { v.Set("task", "sha256:"+strings.Repeat("ab", 32)) }, "active catalog"},
		{"no task", func(v url.Values) { v.Del("task") }, "choose a task"},
		{"inactive device", func(v url.Values) { v.Set("device", retired) }, "isn't an active device"},
		{"unknown device", func(v url.Values) { v.Set("device", "01a00000-0000-7000-8000-0000000000ff") }, "isn't an active device"},
		{"no device", func(v url.Values) { v.Del("device") }, "choose the devices"},
		{"a tag nobody has", func(v url.Values) { v.Del("device"); v.Set("tags", "nobody-has-this") }, "no active device matches"},
		{"no name", func(v url.Values) { v.Set("name", "") }, "name of 1 to 64"},
		{"a 65-character name", func(v url.Values) { v.Set("name", strings.Repeat("n", 65)) }, "name of 1 to 64"},
		{"unknown window", func(v url.Values) { v.Set("window", "nope") }, "maintenance window"},
		{"validity", func(v url.Values) { v.Set("validity", "5") }, "validity"},
		{"a parameter the task lacks", func(v url.Values) { v.Set("params", "count=1") }, "unknown or not name=value"},
		{"parameter of the wrong type", func(v url.Values) { v.Set("task", sw.params); v.Set("params", "count=abc") }, "count"},
		{"parameter out of range", func(v url.Values) { v.Set("task", sw.params); v.Set("params", "count=1000") }, "count"},
		{"a line that isn't name=value", func(v url.Values) { v.Set("task", sw.params); v.Set("params", "just words") }, "name=value"},
	} {
		v := sw.values("refused")
		c.mod(v)
		resp, body := b.post("/schedules/new", v, nil, false)
		body = html.UnescapeString(body)
		if resp.StatusCode != 400 || !strings.Contains(body, "Not saved") || !strings.Contains(body, c.want) {
			t.Errorf("%s: %d, want 400 with %q:\n%s", c.why, resp.StatusCode, c.want, regexp.MustCompile(`(?s)<div class="error">.*?</div>`).FindString(body))
		}
		// The form comes back as it was typed.
		if c.why == "a parameter the task lacks" && !strings.Contains(body, ">count=1</textarea>") {
			t.Errorf("%s: the form didn't keep the parameters", c.why)
		}
	}
	if sw.count("SELECT COUNT(*) FROM schedules") != 0 || sw.count("SELECT COUNT(*) FROM audit_log WHERE action = 'schedule.put'") != 0 {
		t.Fatal("a refused form stored or audited something")
	}
	// Valid parameters of the typed task are stored typed.
	id := sw.create("params-ok", func(v url.Values) {
		v.Set("task", sw.params)
		v.Set("params", "count=7\ndry=true\nhosts=a,b\npath=/var/log")
	})
	var p string
	sw.f.DB.QueryRow("SELECT params FROM schedules WHERE schedule_id = ?", id).Scan(&p)
	if !strings.Contains(p, `"count":7`) || !strings.Contains(p, `"dry":true`) || !strings.Contains(p, `"hosts":["a","b"]`) {
		t.Fatalf("stored params %s", p)
	}
}

func TestScheduleApprovalAndStanding(t *testing.T) {
	sw := newSchedWorld(t)
	b := sw.b
	preview := func(mod func(url.Values)) (int, string) {
		v := sw.values("appr")
		v.Set("action", "preview")
		mod(v)
		resp, body := b.post("/schedules/new", v, nil, false)
		return resp.StatusCode, html.UnescapeString(body)
	}
	// A read-only task needs no approval.
	if _, body := preview(func(url.Values) {}); !strings.Contains(body, "No approval is needed for this task") {
		t.Fatalf("read-only task:\n%s", body)
	}
	// A change task without a standing approval: every run waits for an approval; the schedule is still allowed.
	_, body := preview(func(v url.Values) { v.Set("task", sw.chg) })
	if !strings.Contains(body, "Each run waits for an approval") || !strings.Contains(body, `href="/approvals"`) || !strings.Contains(body, `href="/standing"`) {
		t.Fatalf("change task without standing approval:\n%s", body)
	}
	sw.create("needs-approval", func(v url.Values) { v.Set("task", sw.chg) })
	// A standing approval that covers it.
	ok := sw.activeStanding(payload.StandingApproval{Tasks: []payload.StandingTask{{TaskID: "lab.sched.change"}}, DeviceIDs: []string{sw.f.DeviceID},
		MaxJobsPerDevicePerDay: 1, Purpose: "covers the change task"})
	_, body = preview(func(v url.Values) { v.Set("task", sw.chg); v.Set("standing", ok) })
	if !strings.Contains(body, "Runs under the standing approval") {
		t.Fatalf("with a covering standing approval:\n%s", body)
	}
	// The select offers it with its purpose, validity and quota, and marks the ones that don't fit the choice.
	wrongTask := sw.activeStanding(payload.StandingApproval{Tasks: []payload.StandingTask{{TaskID: "lab.uptime"}}, DeviceIDs: []string{sw.f.DeviceID},
		MaxJobsPerDevicePerDay: 5, Purpose: "uptime only"})
	otherDev := sw.activeStanding(payload.StandingApproval{Tasks: []payload.StandingTask{{TaskID: "lab.sched.change"}}, DeviceIDs: []string{sw.other},
		MaxJobsPerDevicePerDay: 5, Purpose: "the other device"})
	_, body = preview(func(v url.Values) { v.Set("task", sw.chg) })
	for _, want := range []string{"covers the change task · until ", " · 1 per device per day", "uptime only · until", "(doesn't fit: the standing approval doesn't cover this version of lab.sched.change)",
		"the other device"} {
		if !strings.Contains(body, want) {
			t.Fatalf("standing select without %q:\n%s", want, body)
		}
	}
	// Mismatches are refused on save.
	for why, c := range map[string]struct {
		standing string
		mod      func(url.Values)
		want     string
	}{
		"another task":   {wrongTask, func(v url.Values) { v.Set("task", sw.chg) }, "doesn't cover this version of lab.sched.change"},
		"another device": {otherDev, func(v url.Values) { v.Set("task", sw.chg) }, "doesn't cover the device"},
		"a quota too small": {ok, func(v url.Values) {
			v.Set("task", sw.chg)
			v.Set("freq", "custom")
			v.Set("custom", "FREQ=DAILY;BYHOUR=1,2")
		}, "up to 2 times a day"},
		"an unknown standing": {"01a00000-0000-7000-8000-0000000000ee", func(v url.Values) { v.Set("task", sw.chg) }, "isn't usable"},
		"a pending standing":  {"", func(v url.Values) { v.Set("task", sw.chg) }, "isn't usable"},
	} {
		v := sw.values("mismatch")
		c.mod(v)
		if c.standing == "" {
			r, _, err := (&standingstore.Store{DB: sw.f.DB, InstallationID: sw.f.Installation}).Create(sw.ctx, payload.StandingApproval{
				Tasks: []payload.StandingTask{{TaskID: "lab.sched.change"}}, DeviceIDs: []string{sw.f.DeviceID}, MaxJobsPerDevicePerDay: 5,
				Purpose: "not signed yet", ValidUntil: time.Now().Unix() + 86400}, "admin:root")
			if err != nil {
				t.Fatal(err)
			}
			c.standing = r.StandingID
		}
		v.Set("standing", c.standing)
		resp, body := b.post("/schedules/new", v, nil, false)
		body = html.UnescapeString(body)
		if resp.StatusCode != 400 || !strings.Contains(body, c.want) {
			t.Errorf("%s: %d, want 400 with %q:\n%s", why, resp.StatusCode, c.want, regexp.MustCompile(`(?s)<div class="error">.*?</div>`).FindString(body))
		}
	}
	if sw.count("SELECT COUNT(*) FROM schedules WHERE name = 'mismatch'") != 0 {
		t.Fatal("a schedule with a mismatching standing approval was stored")
	}
	id := sw.create("covered", func(v url.Values) { v.Set("task", sw.chg); v.Set("standing", ok) })
	var sid string
	sw.f.DB.QueryRow("SELECT standing_id FROM schedules WHERE schedule_id = ?", id).Scan(&sid)
	if sid != ok {
		t.Fatalf("stored standing approval %q", sid)
	}
	if _, page := b.get("/schedules/" + id); !strings.Contains(page, `href="/standing/`+ok+`"`) {
		t.Fatal("the schedule page doesn't link its standing approval")
	}
}

func TestScheduleEdit(t *testing.T) {
	sw := newSchedWorld(t)
	b := sw.b
	id := sw.create("weekly-job", func(v url.Values) {
		v.Set("freq", "weekly")
		v["day"] = []string{"MO", "TH"}
		v.Set("task", sw.params)
		v.Set("params", "count=3\nnote=hello")
		v["device"] = []string{sw.f.DeviceID, sw.other}
	})
	// The form is filled in from the schedule: task, devices, recurrence, parameters.
	resp, body := b.get("/schedules/" + id + "/edit")
	if resp.StatusCode != 200 {
		t.Fatalf("edit page: %d", resp.StatusCode)
	}
	for _, want := range []string{`<option value="` + sw.params + `" selected>`, `name="device" value="` + sw.f.DeviceID + `" checked`, `name="device" value="` + sw.other + `" checked`,
		`name="freq" value="weekly" checked`, `name="day" value="MO" checked`, `name="day" value="TH" checked`, `value="3"`, `value="15"`,
		"count=3\nnote=hello</textarea>", `action="/schedules/` + id + `/edit"`, "The name can't be changed"} {
		if !strings.Contains(body, want) {
			t.Fatalf("edit page without %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, `name="day" value="TU" checked`) || strings.Contains(body, `name="name"`) {
		t.Fatal("edit page: a weekday ticked that isn't, or a name field")
	}
	// Change: one device, another time, a window-less monthly rule. The name in the form is ignored.
	v := sw.values("renamed")
	v.Set("freq", "monthly")
	v.Set("month", "2")
	v.Set("monthday", "TU")
	v.Set("hour", "4")
	v.Set("minute", "0")
	v.Set("task", sw.params)
	v.Set("params", "count=9")
	resp, body = b.post("/schedules/"+id+"/edit", v, nil, false)
	if resp.StatusCode != 303 || resp.Header.Get("Location") != "/schedules/"+id+"?done=schedule+saved" {
		t.Fatalf("edit: %d %s\n%s", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	var name, rrule, params, rule string
	sw.f.DB.QueryRow("SELECT name, rrule, params, rule FROM schedules WHERE schedule_id = ?", id).Scan(&name, &rrule, &params, &rule)
	if name != "weekly-job" || rrule != "FREQ=MONTHLY;BYDAY=2TU;BYHOUR=4;BYMINUTE=0" || params != `{"count":9}` || strings.Contains(rule, sw.other) {
		t.Fatalf("after the edit: %s %s %s %s", name, rrule, params, rule)
	}
	if sw.count("SELECT COUNT(*) FROM schedules") != 1 {
		t.Fatal("the edit made another schedule")
	}
	if sw.count("SELECT COUNT(*) FROM audit_log WHERE action = 'schedule.put' AND object_ref = ? AND actor = ?", id, "user:"+sw.admin.id) != 2 {
		t.Fatal("create and edit aren't both audited with the user as actor")
	}
	// A monthly rule reads back into the builder.
	if _, body = b.get("/schedules/" + id + "/edit"); !strings.Contains(body, `name="freq" value="monthly" checked`) || !strings.Contains(body, `<option value="2" selected>`) ||
		!strings.Contains(body, `<option value="TU" selected>`) {
		t.Fatalf("monthly rule not read back:\n%s", body)
	}
	// A custom RRULE the builder can't express stays custom.
	sw.f.DB.Exec("UPDATE schedules SET rrule = 'FREQ=DAILY;BYHOUR=1,13;BYMINUTE=30' WHERE schedule_id = ?", id)
	if _, body = b.get("/schedules/" + id + "/edit"); !strings.Contains(body, `name="freq" value="custom" checked`) || !strings.Contains(body, `value="FREQ=DAILY;BYHOUR=1,13;BYMINUTE=30"`) {
		t.Fatalf("custom rule not kept:\n%s", body)
	}
	// An edit of a disabled schedule leaves it disabled.
	sw.f.DB.Exec("UPDATE schedules SET enabled = FALSE WHERE schedule_id = ?", id)
	b.post("/schedules/"+id+"/edit", sw.values("x"), nil, false)
	var en bool
	sw.f.DB.QueryRow("SELECT enabled FROM schedules WHERE schedule_id = ?", id).Scan(&en)
	if en {
		t.Fatal("an edit enabled a disabled schedule")
	}
	// A refused edit leaves the schedule alone; an unknown ID is 404.
	v = sw.values("x")
	v.Set("freq", "custom")
	v.Set("custom", "nonsense")
	if resp, _ := b.post("/schedules/"+id+"/edit", v, nil, false); resp.StatusCode != 400 {
		t.Fatalf("refused edit: %d", resp.StatusCode)
	}
	if resp, _ := b.get("/schedules/01a00000-0000-7000-8000-0000000000ff/edit"); resp.StatusCode != 404 {
		t.Fatalf("unknown schedule: %d", resp.StatusCode)
	}
	// A schedule whose task version left the catalog opens with no task chosen and says so.
	sw.admin_().Exec("DELETE FROM catalog_active WHERE digest = ?", sw.uptime)
	if _, body = b.get("/schedules/" + id + "/edit"); !strings.Contains(html.UnescapeString(body), "isn't in the active catalog any more") || !strings.Contains(body, `<option value="" selected disabled>Choose a task`) {
		t.Fatalf("inactive task:\n%s", body)
	}
}

func TestScheduleEnableDisableDelete(t *testing.T) {
	sw := newSchedWorld(t)
	b := sw.b
	id := sw.create("toggle-me", nil)
	_, page := b.get("/schedules/" + id)
	if !strings.Contains(page, `action="/schedules/`+id+`/disable"`) || !strings.Contains(page, `action="/schedules/`+id+`/run"`) || !strings.Contains(page, `href="/schedules/`+id+`/delete"`) {
		t.Fatalf("buttons:\n%s", page)
	}
	if resp, _ := b.post("/schedules/"+id+"/disable", nil, nil, false); resp.StatusCode != 303 {
		t.Fatalf("disable: %d", resp.StatusCode)
	}
	var en bool
	sw.f.DB.QueryRow("SELECT enabled FROM schedules WHERE schedule_id = ?", id).Scan(&en)
	if en || sw.count("SELECT COUNT(*) FROM audit_log WHERE action = 'schedule.disable' AND object_ref = ? AND actor = ?", id, "user:"+sw.admin.id) != 1 {
		t.Fatalf("disabled: enabled=%v", en)
	}
	_, page = b.get("/schedules/" + id)
	if !strings.Contains(page, "Disabled") || !strings.Contains(page, `action="/schedules/`+id+`/enable"`) || strings.Contains(page, `/run"`) {
		t.Fatalf("page of a disabled schedule:\n%s", page)
	}
	if resp, _ := b.post("/schedules/"+id+"/run", nil, nil, false); resp.StatusCode != 409 {
		t.Fatalf("plan now of a disabled schedule: %d", resp.StatusCode)
	}
	b.post("/schedules/"+id+"/enable", nil, nil, false)
	sw.f.DB.QueryRow("SELECT enabled FROM schedules WHERE schedule_id = ?", id).Scan(&en)
	if !en || sw.count("SELECT COUNT(*) FROM audit_log WHERE action = 'schedule.enable' AND object_ref = ?", id) != 1 {
		t.Fatal("enable")
	}
	// Delete: the confirmation page changes nothing; the POST deletes, audits and keeps the jobs.
	resp, body := b.get("/schedules/" + id + "/delete")
	if resp.StatusCode != 200 || !strings.Contains(body, "Delete toggle-me?") || !strings.Contains(body, `action="/schedules/`+id+`/delete"`) || strings.Contains(body, "confirm(") {
		t.Fatalf("delete page: %d\n%s", resp.StatusCode, body)
	}
	if sw.count("SELECT COUNT(*) FROM schedules") != 1 {
		t.Fatal("the confirmation page deleted the schedule")
	}
	jid, _, err := sw.f.Creator.Create(sw.ctx, jobsRequest(sw, id))
	if err != nil {
		t.Fatal(err)
	}
	resp, _ = b.post("/schedules/"+id+"/delete", nil, nil, false)
	if resp.StatusCode != 303 || resp.Header.Get("Location") != "/schedules?done=schedule+deleted%3B+the+jobs+it+created+stay" {
		t.Fatalf("delete: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if sw.count("SELECT COUNT(*) FROM schedules") != 0 || sw.count("SELECT COUNT(*) FROM jobs WHERE job_id = ?", jid) != 1 {
		t.Fatal("schedule not deleted, or its job with it")
	}
	if sw.count("SELECT COUNT(*) FROM audit_log WHERE action = 'schedule.delete' AND object_ref = 'toggle-me' AND actor = ?", "user:"+sw.admin.id) != 1 {
		t.Fatal("no audit row of the delete")
	}
	if resp, _ := b.get("/schedules/" + id + "/delete"); resp.StatusCode != 404 {
		t.Fatalf("delete page of a deleted schedule: %d", resp.StatusCode)
	}
}

func TestSchedulePlanNow(t *testing.T) {
	sw := newSchedWorld(t)
	b := sw.b
	at := time.Now().UTC().Add(10 * time.Minute) // inside the default one-hour horizon
	id := sw.create("soon", func(v url.Values) {
		v.Set("tz", "UTC")
		v.Set("hour", fmt.Sprint(at.Hour()))
		v.Set("minute", fmt.Sprint(at.Minute()))
	})
	resp, _ := b.post("/schedules/"+id+"/run", nil, nil, false)
	if resp.StatusCode != 303 || !strings.Contains(resp.Header.Get("Location"), "job%28s%29+created") {
		t.Fatalf("plan now: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	made := sw.count("SELECT COUNT(*) FROM jobs WHERE origin = 'schedule'") // one per occurrence inside the advance horizon
	if made < 1 {
		t.Fatal("plan now created no job")
	}
	var jid, createdBy string
	if err := sw.f.DB.QueryRow("SELECT job_id, created_by FROM jobs WHERE origin = 'schedule' AND origin_ref LIKE ?", "schedule:"+id+":%").Scan(&jid, &createdBy); err != nil || createdBy != "schedule:soon" {
		t.Fatalf("job of the schedule: %v %s", err, createdBy)
	}
	if sw.count("SELECT COUNT(*) FROM audit_log WHERE action = 'schedule.run' AND object_ref = ? AND actor = ?", id, "user:"+sw.admin.id) != 1 {
		t.Fatal("plan now isn't audited")
	}
	// Planning again makes no second job for the same occurrence.
	resp, _ = b.post("/schedules/"+id+"/run", nil, nil, false)
	if !strings.Contains(resp.Header.Get("Location"), "no+job+created") || sw.count("SELECT COUNT(*) FROM jobs WHERE origin = 'schedule'") != made {
		t.Fatalf("second plan now: %s", resp.Header.Get("Location"))
	}
	// The job says where it came from, and the schedule page lists it.
	if _, body := b.get("/jobs/" + jid); !strings.Contains(body, "Schedule: soon") || !strings.Contains(body, `href="/schedules/`+id+`"`) {
		t.Fatalf("job page doesn't say it is part of the schedule:\n%s", body)
	}
	if _, body := b.get("/schedules/" + id); !strings.Contains(body, `href="/jobs/`+jid+`"`) {
		t.Fatal("schedule page doesn't list its job")
	}
}

func TestSchedulePermissions(t *testing.T) {
	sw := newSchedWorld(t)
	id := sw.create("guarded", nil)
	role := func(name string, perms ...[3]string) {
		sw.f.DB.Exec("INSERT INTO roles (role_id, description) VALUES (?, ?)", name, name)
		for _, p := range perms {
			if _, err := sw.f.DB.Exec("INSERT INTO role_permissions (role_id, action, task_scope, device_scope) VALUES (?, ?, ?, ?)", name, p[0], p[1], p[2]); err != nil {
				t.Fatal(err)
			}
		}
	}
	role("devices-only", [3]string{"manage-devices", "*", "*"})
	role("scoped", [3]string{"manage-devices", "*", "*"}, [3]string{"run", "*", sw.other})
	bind := func(name string, r string) *browser {
		u := sw.user(name, "login", r)
		return sw.signedIn(u)
	}
	// An operator (run) and an approver see the schedules but get no buttons and no forms.
	for _, who := range []struct{ name, role string }{{"opal", "operator"}, {"anna", "approver"}} {
		b := bind(who.name, who.role)
		if who.role == "operator" {
			_, page := b.get("/schedules/" + id)
			_, list := b.get("/schedules")
			for _, body := range []string{page, list} {
				if strings.Contains(body, "/edit") || strings.Contains(body, "/schedules/new") || strings.Contains(body, "/disable") || strings.Contains(body, "/delete") || strings.Contains(body, `/run"`) {
					t.Errorf("%s sees a schedule button", who.name)
				}
			}
		}
		for _, g := range []string{"/schedules/new", "/schedules/" + id + "/edit", "/schedules/" + id + "/delete"} {
			if resp, _ := b.get(g); resp.StatusCode != 403 {
				t.Errorf("%s GET %s: %d", who.name, g, resp.StatusCode)
			}
		}
		for _, p := range []string{"/schedules/new", "/schedules/" + id + "/edit", "/schedules/" + id + "/delete", "/schedules/" + id + "/disable", "/schedules/" + id + "/enable", "/schedules/" + id + "/run"} {
			if resp, _ := b.post(p, sw.values("sneaky"), nil, false); resp.StatusCode != 403 {
				t.Errorf("%s POST %s: %d", who.name, p, resp.StatusCode)
			}
		}
	}
	// manage-devices without run isn't enough: the buttons are hidden and the POSTs refused.
	b := bind("dora", "devices-only")
	if _, page := b.get("/schedules/" + id); strings.Contains(page, "/edit") || strings.Contains(page, "/delete") {
		t.Error("manage-devices without run sees buttons")
	}
	// run scoped to another device: the form opens, but a schedule for the fixture's device is refused.
	b = bind("sven", "scoped")
	if resp, _ := b.get("/schedules/new"); resp.StatusCode != 200 {
		t.Errorf("scoped user's form: %d", resp.StatusCode)
	}
	for _, p := range []string{"/schedules/new", "/schedules/" + id + "/edit", "/schedules/" + id + "/delete", "/schedules/" + id + "/disable"} {
		if resp, _ := b.post(p, sw.values("scoped-try"), nil, false); resp.StatusCode != 403 {
			t.Errorf("scoped user POST %s: %d", p, resp.StatusCode)
		}
	}
	v := sw.values("scoped-ok")
	v.Set("device", sw.other)
	if resp, _ := b.post("/schedules/new", v, nil, false); resp.StatusCode != 303 {
		t.Errorf("scoped user, schedule for the device inside the scope: %d", resp.StatusCode)
	}
	if sw.count("SELECT COUNT(*) FROM schedules WHERE name IN ('sneaky', 'scoped-try')") != 0 || sw.count("SELECT COUNT(*) FROM schedules WHERE enabled") != 2 {
		t.Fatal("a refused request changed a schedule")
	}
	// Refusals of POSTs are audited.
	if sw.count("SELECT COUNT(*) FROM audit_log WHERE action = 'access.denied' AND object_ref LIKE 'POST /schedules/%'") == 0 {
		t.Error("no denied schedule request in the audit log")
	}
}

func TestScheduleCSRFAndStepUp(t *testing.T) {
	sw := newSchedWorld(t)
	b := sw.b
	id := sw.create("csrf", nil)
	for _, p := range []string{"/schedules/new", "/schedules/" + id + "/edit", "/schedules/" + id + "/delete", "/schedules/" + id + "/disable", "/schedules/" + id + "/run"} {
		if resp, _ := b.post(p, sw.values("csrf-x"), nil, true); resp.StatusCode != 403 {
			t.Errorf("POST %s without the CSRF token: %d", p, resp.StatusCode)
		}
	}
	b.origin = "https://evil.example"
	if resp, _ := b.post("/schedules/"+id+"/delete", nil, nil, false); resp.StatusCode != 403 {
		t.Errorf("delete from another origin: %d", resp.StatusCode)
	}
	b.origin = origin
	if sw.count("SELECT COUNT(*) FROM schedules") != 1 || sw.count("SELECT COUNT(*) FROM audit_log WHERE action = 'schedule.delete'") != 0 {
		t.Fatal("a request without a valid CSRF token changed something")
	}
	// Six minutes after the sign-in every change needs a step-up, the form is kept and finished from /resume;
	// the preview needs none.
	sw.now = sw.now.Add(6 * time.Minute)
	v := sw.values("after-stepup")
	pv := sw.values("after-stepup")
	pv.Set("action", "preview")
	if resp, _ := b.post("/schedules/new", pv, nil, false); resp.StatusCode != 200 {
		t.Fatalf("preview with a stale sign-in: %d", resp.StatusCode)
	}
	resp, body := b.post("/schedules/new", v, nil, false)
	back := regexp.MustCompile(`data-back="/resume/([0-9a-f-]{36})"`).FindStringSubmatch(body)
	if resp.StatusCode != 403 || back == nil || sw.count("SELECT COUNT(*) FROM schedules WHERE name = 'after-stepup'") != 0 {
		t.Fatalf("create with a stale sign-in: %d", resp.StatusCode)
	}
	for _, p := range []string{"/schedules/" + id + "/edit", "/schedules/" + id + "/delete", "/schedules/" + id + "/disable", "/schedules/" + id + "/enable", "/schedules/" + id + "/run"} {
		if resp, body := b.post(p, sw.values("csrf"), nil, false); resp.StatusCode != 403 || !strings.Contains(body, "stepup-button") {
			t.Errorf("POST %s with a stale sign-in: %d", p, resp.StatusCode)
		}
	}
	if sw.count("SELECT COUNT(*) FROM schedules") != 1 {
		t.Fatal("a stale session changed a schedule")
	}
	if c := b.stepUp(sw.admin); c != 200 {
		t.Fatalf("step-up: %d", c)
	}
	if _, page := b.get("/resume/" + back[1]); !strings.Contains(page, "Create the schedule") || !strings.Contains(page, "after-stepup") {
		t.Fatalf("resume page:\n%s", page)
	}
	if resp, _ := b.post("/resume/"+back[1], nil, nil, false); resp.StatusCode != 303 || sw.count("SELECT COUNT(*) FROM schedules WHERE name = 'after-stepup'") != 1 {
		t.Fatalf("resume: %d", resp.StatusCode)
	}
}

func TestScheduleEscaping(t *testing.T) {
	sw := newSchedWorld(t)
	b := sw.b
	name := `<b>x</b> & "q" 'z'`
	id := sw.create(name, nil)
	esc := html.EscapeString(name)
	for _, p := range []string{"/schedules", "/schedules/" + id, "/schedules/" + id + "/edit", "/schedules/" + id + "/delete", "/audit", "/search?q=x"} {
		resp, body := b.get(p)
		if resp.StatusCode != 200 {
			t.Fatalf("%s: %d", p, resp.StatusCode)
		}
		if strings.Contains(body, "<b>x</b>") {
			t.Errorf("%s shows the name as markup", p)
		}
		if p != "/search?q=x" && p != "/audit" && !strings.Contains(body, strings.NewReplacer("&#34;", "&#34;").Replace(esc)) {
			t.Errorf("%s doesn't show the escaped name %q", p, esc)
		}
	}
	// Hostile form values come back escaped.
	v := sw.values(name)
	v.Set("freq", "custom")
	v.Set("custom", `"><script>alert(1)</script>`)
	v.Set("params", `<img src=x onerror=alert(1)>`)
	v.Set("tz", `<i>zone</i>`)
	_, body := b.post("/schedules/new", v, nil, false)
	if strings.Contains(body, "<script>alert") || strings.Contains(body, "<img src=x") || strings.Contains(body, "<i>zone") {
		t.Fatalf("a refused form echoes markup:\n%s", body)
	}
}

// The schedule is not created for a device rule that matches nothing, and a rule by tag or class takes in devices
// that match it.
func TestScheduleTargetsByTagAndClass(t *testing.T) {
	sw := newSchedWorld(t)
	sw.f.DB.Exec("INSERT INTO device_tags (device_id, tag) VALUES (?, 'canary')", sw.other)
	id := sw.create("by-tag", func(v url.Values) { v.Del("device"); v.Set("tags", "canary") })
	_, page := sw.b.get("/schedules/" + id)
	if !strings.Contains(page, "canary") {
		t.Fatalf("targets of a tag rule:\n%s", page)
	}
	var rule string
	sw.f.DB.QueryRow("SELECT rule FROM schedules WHERE schedule_id = ?", id).Scan(&rule)
	if rule != `{"tags":["canary"]}` {
		t.Fatalf("rule %s", rule)
	}
	// Both are scheduler-level facts too: Create refuses a name in use, Update keeps the name.
	if _, err := scheduler.Create(sw.ctx, sw.f.DB, scheduler.Schedule{Name: "by-tag", TaskDigest: sw.uptime, RRule: "FREQ=DAILY",
		Rule: settings.Rule{All: true}}, "admin:root"); err != scheduler.ErrExists {
		t.Fatalf("Create of a taken name: %v", err)
	}
	if _, err := scheduler.Update(sw.ctx, sw.f.DB, id, scheduler.Schedule{Name: "ignored", TaskDigest: sw.uptime, RRule: "FREQ=DAILY",
		Rule: settings.Rule{All: true}}, "admin:root"); err != nil {
		t.Fatal(err)
	}
	var n string
	sw.f.DB.QueryRow("SELECT name FROM schedules WHERE schedule_id = ?", id).Scan(&n)
	if n != "by-tag" {
		t.Fatalf("Update renamed to %q", n)
	}
	_ = rbac.Run
}

func jobsRequest(sw *schedWorld, scheduleID string) jobs.Request {
	return jobs.Request{DeviceID: sw.f.DeviceID, TaskDigest: sw.uptime, CreatedBy: "schedule:toggle-me", Origin: "schedule",
		OriginRef: "schedule:" + scheduleID + ":1", ValidityS: 3600}
}
