// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui_test

import (
	"html"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"mmp/common/payload"
)

// matched reads a schedule's stored snapshot.
func (sw *schedWorld) matched(id string) (ids []string, by string) {
	sw.t.Helper()
	var js string
	if err := sw.f.DB.QueryRow("SELECT matched_devices, COALESCE(matched_by, '') FROM schedules WHERE schedule_id = ?", id).Scan(&js, &by); err != nil {
		sw.t.Fatal(err)
	}
	for _, m := range regexp.MustCompile(`[0-9a-f-]{36}`).FindAllString(js, -1) {
		ids = append(ids, m)
	}
	return ids, by
}

func (sw *schedWorld) tag(dev, tag string) {
	sw.f.DB.Exec("INSERT INTO device_tags (device_id, tag) VALUES (?, ?)", dev, tag)
}

// The snapshot: a save stores the devices the tags match, the page and the list say what it is and how it differs
// from the devices that match now, and Update tag/class matching shows the difference and stores the new list.
func TestScheduleMatchingSnapshotAndUpdate(t *testing.T) {
	sw := newSchedWorld(t)
	b := sw.b
	sw.tag(sw.other, "canary")
	tagged := func(v url.Values) { v.Del("device"); v.Set("tags", "canary") }
	id := sw.create("by-tag", tagged)
	if m, by := sw.matched(id); !slices.Equal(m, []string{sw.other}) || by != "user:"+sw.admin.id {
		t.Fatalf("snapshot after create: %v by %q", m, by)
	}
	_, page := b.get("/schedules/" + id)
	page = html.UnescapeString(page)
	if !strings.Contains(page, "Matched when last updated (") || !strings.Contains(page, "1 device</strong>") || !strings.Contains(page, "+0 new") || !strings.Contains(page, "Up to date") ||
		!strings.Contains(page, "Update tag/class matching") || !strings.Contains(page, "not</strong> included until someone updates the matching") {
		t.Fatalf("schedule page, up to date:\n%s", page)
	}
	// A device that starts matching later isn't in the snapshot: the page and the list say so.
	sw.tag(sw.f.DeviceID, "canary")
	_, page = b.get("/schedules/" + id)
	if !strings.Contains(page, "+1 new") || !strings.Contains(page, "Not up to date") {
		t.Fatalf("schedule page, one new device:\n%s", page)
	}
	if _, list := b.get("/schedules"); !strings.Contains(list, "1 matched") || !strings.Contains(list, "1 new matching") {
		t.Fatalf("list without the new-matching column:\n%s", list)
	}
	// The review: the device to add by name, a confirm form; nothing is stored by looking at it.
	resp, rev := b.get("/schedules/" + id + "/rematch")
	rev = html.UnescapeString(rev)
	if resp.StatusCode != 200 || !strings.Contains(rev, "Would be added (1)") || !strings.Contains(rev, "test</a>") || !strings.Contains(rev, "Would be removed (0)") ||
		!strings.Contains(rev, `action="/schedules/`+id+`/rematch"`) || !strings.Contains(rev, `name="csrf"`) || !strings.Contains(rev, "not included until someone updates the matching") {
		t.Fatalf("review: %d\n%s", resp.StatusCode, rev)
	}
	if m, _ := sw.matched(id); len(m) != 1 {
		t.Fatal("the review stored something")
	}
	// The other device leaves the tag: it's listed for removal.
	sw.f.DB.Exec("DELETE FROM device_tags WHERE device_id = ?", sw.other)
	_, rev = b.get("/schedules/" + id + "/rematch")
	if !strings.Contains(html.UnescapeString(rev), "Would be removed (1)") || !strings.Contains(rev, "second</a>") {
		t.Fatalf("review with a removal:\n%s", rev)
	}
	// Confirm: stored, with the signed-in user; audited with the added and removed IDs and the actor.
	resp, _ = b.post("/schedules/"+id+"/rematch", url.Values{}, nil, false)
	if resp.StatusCode != 303 || !strings.Contains(resp.Header.Get("Location"), "matching+updated%3A+1+device") {
		t.Fatalf("confirm: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if m, by := sw.matched(id); !slices.Equal(m, []string{sw.f.DeviceID}) || by != "user:"+sw.admin.id {
		t.Fatalf("snapshot after update: %v by %q", m, by)
	}
	var actor, data string
	if err := sw.f.DB.QueryRow("SELECT actor, data FROM audit_log WHERE action = 'schedule.rematch' AND object_ref = ?", id).Scan(&actor, &data); err != nil ||
		actor != "user:"+sw.admin.id || !strings.Contains(data, `"added":["`+sw.f.DeviceID+`"]`) || !strings.Contains(data, `"removed":["`+sw.other+`"]`) {
		t.Fatalf("audit: %q %s %v", actor, data, err)
	}
	// Nothing to change now: the review says so and has no confirm button.
	_, rev = b.get("/schedules/" + id + "/rematch")
	if !strings.Contains(rev, "up to date; there is nothing to change") || strings.Contains(rev, "Update matching</button>") {
		t.Fatalf("review without changes:\n%s", rev)
	}
	// A schedule of listed devices only has no matching.
	listed := sw.create("listed", nil)
	if resp, _ := b.get("/schedules/" + listed + "/rematch"); resp.StatusCode != 409 {
		t.Errorf("review of a listed-only schedule: %d", resp.StatusCode)
	}
	if _, page := b.get("/schedules/" + listed); strings.Contains(page, "Update tag/class matching") {
		t.Error("a listed-only schedule offers to update its matching")
	}
}

// Edit and Preview: the form shows the snapshot a save stores and the difference from the stored one; a save takes it.
func TestScheduleEditStoresNewSnapshot(t *testing.T) {
	sw := newSchedWorld(t)
	b := sw.b
	sw.tag(sw.other, "canary")
	id := sw.create("by-tag", func(v url.Values) { v.Del("device"); v.Set("tags", "canary") })
	sw.tag(sw.f.DeviceID, "canary")
	v := sw.values("by-tag")
	v.Del("device")
	v.Set("tags", "canary")
	v.Set("action", "preview")
	_, body := b.post("/schedules/"+id+"/edit", v, nil, false)
	body = html.UnescapeString(body)
	if !strings.Contains(body, "Saving stores these 2 device(s)") || !strings.Contains(body, "+1 added</strong> (test)") || !strings.Contains(body, "−0 removed") ||
		!strings.Contains(body, "not included until someone updates the matching") {
		t.Fatalf("preview of an edit:\n%s", body)
	}
	if m, _ := sw.matched(id); len(m) != 1 {
		t.Fatal("the preview stored a snapshot")
	}
	v.Set("action", "save")
	if resp, _ := b.post("/schedules/"+id+"/edit", v, nil, false); resp.StatusCode != 303 {
		t.Fatalf("save: %d", resp.StatusCode)
	}
	if m, by := sw.matched(id); len(m) != 2 || by != "user:"+sw.admin.id {
		t.Fatalf("snapshot after the edit: %v %q", m, by)
	}
	// A new schedule's preview shows what its first snapshot would hold.
	nv := sw.values("fresh")
	nv.Del("device")
	nv.Set("all", "on")
	nv.Set("action", "preview")
	_, body = b.post("/schedules/new", nv, nil, false)
	if !strings.Contains(body, "Saving stores these 2 device(s)") {
		t.Fatalf("preview of a new schedule with all devices:\n%s", body)
	}
}

func TestScheduleRematchPermissions(t *testing.T) {
	sw := newSchedWorld(t)
	sw.tag(sw.other, "canary")
	id := sw.create("guarded", func(v url.Values) { v.Del("device"); v.Set("tags", "canary") })
	sw.tag(sw.f.DeviceID, "canary")
	sw.f.DB.Exec("INSERT INTO roles (role_id, description) VALUES ('scoped2', 'scoped2')")
	sw.f.DB.Exec("INSERT INTO role_permissions (role_id, action, task_scope, device_scope) VALUES ('scoped2', 'manage-devices', '*', '*'), ('scoped2', 'run', '*', ?)", sw.other)
	for _, who := range []struct{ name, role string }{{"opal", "operator"}, {"anna", "approver"}, {"sven", "scoped2"}} {
		b := sw.signedIn(sw.user(who.name, "login", who.role))
		if who.role == "operator" {
			if _, page := b.get("/schedules/" + id); strings.Contains(page, "/rematch") {
				t.Errorf("%s sees the update button", who.name)
			}
		}
		if resp, _ := b.get("/schedules/" + id + "/rematch"); resp.StatusCode != 403 {
			t.Errorf("%s GET rematch: %d", who.name, resp.StatusCode)
		}
		if resp, _ := b.post("/schedules/"+id+"/rematch", url.Values{}, nil, false); resp.StatusCode != 403 {
			t.Errorf("%s POST rematch: %d", who.name, resp.StatusCode)
		}
	}
	// sven may run the task on one device only: the update would add the other one, which is refused.
	if m, _ := sw.matched(id); !slices.Equal(m, []string{sw.other}) {
		t.Fatalf("a refused update changed the snapshot: %v", m)
	}
	if sw.count("SELECT COUNT(*) FROM audit_log WHERE action = 'schedule.rematch'") != 0 {
		t.Fatal("a refused update was audited as done")
	}
	if sw.count("SELECT COUNT(*) FROM audit_log WHERE action = 'access.denied' AND object_ref LIKE 'POST /schedules/%/rematch'") == 0 {
		t.Error("no denied update in the audit log")
	}
}

func TestScheduleRematchCSRFAndStepUp(t *testing.T) {
	sw := newSchedWorld(t)
	b := sw.b
	sw.tag(sw.other, "canary")
	id := sw.create("csrf-m", func(v url.Values) { v.Del("device"); v.Set("tags", "canary") })
	sw.tag(sw.f.DeviceID, "canary")
	if resp, _ := b.post("/schedules/"+id+"/rematch", url.Values{}, nil, true); resp.StatusCode != 403 {
		t.Errorf("POST without the CSRF token: %d", resp.StatusCode)
	}
	b.origin = "https://evil.example"
	if resp, _ := b.post("/schedules/"+id+"/rematch", url.Values{}, nil, false); resp.StatusCode != 403 {
		t.Errorf("POST from another origin: %d", resp.StatusCode)
	}
	b.origin = origin
	sw.now = sw.now.Add(6 * time.Minute)
	resp, body := b.post("/schedules/"+id+"/rematch", url.Values{}, nil, false)
	back := regexp.MustCompile(`data-back="/resume/([0-9a-f-]{36})"`).FindStringSubmatch(body)
	if resp.StatusCode != 403 || back == nil || !strings.Contains(body, "stepup-button") {
		t.Fatalf("update with a stale sign-in: %d\n%s", resp.StatusCode, body)
	}
	if m, _ := sw.matched(id); len(m) != 1 || sw.count("SELECT COUNT(*) FROM audit_log WHERE action = 'schedule.rematch'") != 0 {
		t.Fatal("a stale session or a request without CSRF changed the matching")
	}
	if c := b.stepUp(sw.admin); c != 200 {
		t.Fatalf("step-up: %d", c)
	}
	if _, page := b.get("/resume/" + back[1]); !strings.Contains(page, "Update the tag and class matching of the schedule csrf-m") {
		t.Fatalf("resume page:\n%s", page)
	}
	if resp, _ := b.post("/resume/"+back[1], nil, nil, false); resp.StatusCode != 303 {
		t.Fatalf("resume: %d", resp.StatusCode)
	}
	if m, _ := sw.matched(id); len(m) != 2 || sw.count("SELECT COUNT(*) FROM audit_log WHERE action = 'schedule.rematch'") != 1 {
		t.Fatalf("after the resume: %v", m)
	}
}

// A standing approval of the schedule has to cover the devices an update would add, as it must when the schedule is saved.
func TestScheduleRematchStandingMustCover(t *testing.T) {
	sw := newSchedWorld(t)
	b := sw.b
	sw.tag(sw.other, "canary")
	st := sw.activeStanding(payload.StandingApproval{Tasks: []payload.StandingTask{{TaskID: "lab.sched.change"}}, DeviceIDs: []string{sw.other},
		MaxJobsPerDevicePerDay: 5, Purpose: "the other device only"})
	id := sw.create("with-standing", func(v url.Values) {
		v.Del("device")
		v.Set("tags", "canary")
		v.Set("task", sw.chg)
		v.Set("standing", st)
	})
	sw.tag(sw.f.DeviceID, "canary")
	resp, rev := b.get("/schedules/" + id + "/rematch")
	rev = html.UnescapeString(rev)
	if resp.StatusCode != 200 || !strings.Contains(rev, "Can't update the matching") || !strings.Contains(rev, "doesn't cover the device") || strings.Contains(rev, "Update matching</button>") {
		t.Fatalf("review:\n%s", rev)
	}
	if resp, _ := b.post("/schedules/"+id+"/rematch", url.Values{}, nil, false); resp.StatusCode != 409 {
		t.Errorf("update not covered by the standing approval: %d", resp.StatusCode)
	}
	if m, _ := sw.matched(id); len(m) != 1 {
		t.Fatalf("snapshot changed: %v", m)
	}
}

// The monthly recurrence has two forms; the edit form reads either back.
func TestScheduleMonthlyOnADay(t *testing.T) {
	sw := newSchedWorld(t)
	b := sw.b
	for _, c := range []struct {
		mod  func(url.Values)
		rule string
		in   string
	}{
		{func(v url.Values) { v.Set("freq", "monthly"); v.Set("monthmode", "day"); v.Set("dom", "15") }, "FREQ=MONTHLY;BYMONTHDAY=15;BYHOUR=3;BYMINUTE=15", "monthly on day 15 at 03:15"},
		{func(v url.Values) { v.Set("freq", "monthly"); v.Set("monthmode", "day"); v.Set("dom", "-1") }, "FREQ=MONTHLY;BYMONTHDAY=-1;BYHOUR=3;BYMINUTE=15", "monthly on the last day at 03:15"},
		{func(v url.Values) {
			v.Set("freq", "monthly")
			v.Set("monthmode", "weekday")
			v.Set("month", "2")
			v.Set("monthday", "TU")
		}, "FREQ=MONTHLY;BYDAY=2TU;BYHOUR=3;BYMINUTE=15", "the 2nd Tue"},
		{func(v url.Values) { v.Set("freq", "monthly"); v.Set("month", "-1"); v.Set("monthday", "FR") }, "FREQ=MONTHLY;BYDAY=-1FR;BYHOUR=3;BYMINUTE=15", "the last Fri"}, // no monthmode field: the weekday form
		{func(v url.Values) { v.Set("freq", "custom"); v.Set("custom", "FREQ=MONTHLY;BYMONTHDAY=1,15;BYHOUR=2") }, "FREQ=MONTHLY;BYMONTHDAY=1,15;BYHOUR=2", "monthly on days 1 and 15 at 02:00"},
	} {
		v := sw.values("x")
		v.Set("action", "preview")
		c.mod(v)
		if resp, body := b.post("/schedules/new", v, nil, false); resp.StatusCode != 200 || !strings.Contains(body, c.rule) || !strings.Contains(body, c.in) {
			t.Fatalf("recurrence %s: %d, no %q / %q in\n%s", c.rule, resp.StatusCode, c.rule, c.in, body)
		}
	}
	for _, bad := range []struct{ mode, dom string }{{"day", "0"}, {"day", "32"}, {"day", "-2"}, {"day", ""}, {"day", "x"}} {
		v := sw.values("bad")
		v.Set("freq", "monthly")
		v.Set("monthmode", bad.mode)
		v.Set("dom", bad.dom)
		if resp, body := b.post("/schedules/new", v, nil, false); resp.StatusCode != 400 || !strings.Contains(body, "day of the month") {
			t.Errorf("day %q: %d", bad.dom, resp.StatusCode)
		}
	}
	// BYDAY and BYMONTHDAY together are refused.
	v := sw.values("both")
	v.Set("freq", "custom")
	v.Set("custom", "FREQ=MONTHLY;BYDAY=2TU;BYMONTHDAY=15")
	if resp, body := b.post("/schedules/new", v, nil, false); resp.StatusCode != 400 || !strings.Contains(body, "BYMONTHDAY together with BYDAY") {
		t.Errorf("both: %d", resp.StatusCode)
	}
	// Round trip through the edit form: a single day (and the last day) opens in the builder, several days as custom text.
	for rule, want := range map[string][]string{
		"FREQ=MONTHLY;BYMONTHDAY=15;BYHOUR=3;BYMINUTE=15": {`value="monthly" checked`, `name="monthmode" value="day" checked`, `<option value="15" selected>`},
		"FREQ=MONTHLY;BYMONTHDAY=-1;BYHOUR=4;BYMINUTE=0":  {`value="monthly" checked`, `name="monthmode" value="day" checked`, `<option value="-1" selected>`},
		"FREQ=MONTHLY;BYDAY=-1FR;BYHOUR=3;BYMINUTE=15":    {`value="monthly" checked`, `name="monthmode" value="weekday" checked`, `<option value="FR" selected>`},
		"FREQ=MONTHLY;BYMONTHDAY=1,15;BYHOUR=2":           {`value="custom" checked`, `value="FREQ=MONTHLY;BYMONTHDAY=1,15;BYHOUR=2"`},
		"FREQ=MONTHLY;BYMONTHDAY=-2;BYHOUR=2":             {`value="custom" checked`, `value="FREQ=MONTHLY;BYMONTHDAY=-2;BYHOUR=2"`},
	} {
		id := sw.create("m-"+strings.NewReplacer(";", "", "=", "", "FREQMONTHLY", "").Replace(rule), func(v url.Values) { v.Set("freq", "custom"); v.Set("custom", rule) })
		_, form := b.get("/schedules/" + id + "/edit")
		for _, w := range want {
			if !strings.Contains(form, w) {
				t.Errorf("%s: edit form without %q", rule, w)
			}
		}
	}
	if _, form := b.get("/schedules/new"); !strings.Contains(form, "A day a month doesn't have is skipped that month") {
		t.Error("the form doesn't say that a day a month lacks is skipped")
	}
}
