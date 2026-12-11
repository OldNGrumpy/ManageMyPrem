// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui_test

import (
	"net/url"
	"path"
	"regexp"
	"strings"
	"testing"
	"time"

	"mmp/common/payload"
	"mmp/server/internal/standingstore"
	"mmp/server/internal/standingwatch"
)

// Renew on a standing approval's page, the expiry warning window option, and what the list, the page and the Overview say.

// expiring makes an active standing approval for the uptime task that ends in the given number of days.
func (sw *schedWorld) expiring(purpose string, days int) string {
	return sw.activeStanding(payload.StandingApproval{Purpose: purpose, Tasks: []payload.StandingTask{{TaskID: "lab.uptime"}}, DeviceIDs: []string{sw.f.DeviceID},
		MaxJobsPerDevicePerDay: 2, ValidUntil: time.Now().Add(time.Duration(days) * 24 * time.Hour).Unix()})
}

func (sw *schedWorld) renew(b *browser, id string, days string) (int, string, string) {
	v := url.Values{}
	if days != "" {
		v.Set("days", days)
	}
	resp, body := b.post("/standing/"+id+"/renew", v, nil, false)
	return resp.StatusCode, resp.Header.Get("Location"), body
}

func TestStandingRenewFlow(t *testing.T) {
	sw := newSchedWorld(t)
	old := sw.expiring("Nightly uptime", 3)
	_, page := sw.b.get("/standing/" + old)
	if !strings.Contains(page, `action="/standing/`+old+`/renew"`) || !strings.Contains(page, "Expires") || !strings.Contains(page, "no renewal yet") {
		t.Fatalf("page of an expiring approval:\n%s", page)
	}
	code, loc, body := sw.renew(sw.b, old, "14")
	if code != 303 {
		t.Fatalf("renew: %d\n%s", code, body)
	}
	id := path.Base(strings.SplitN(loc, "?", 2)[0])
	if id == old || !strings.HasPrefix(loc, "/standing/") || !strings.Contains(loc, "done=") {
		t.Fatalf("location %q", loc)
	}
	var renews, state, purpose string
	var from, until, oldUntil int64
	if err := sw.f.DB.QueryRow("SELECT renews, state, purpose, valid_from, valid_until FROM standing_approvals WHERE standing_id = ?", id).Scan(&renews, &state, &purpose, &from, &until); err != nil {
		t.Fatal(err)
	}
	sw.f.DB.QueryRow("SELECT valid_until FROM standing_approvals WHERE standing_id = ?", old).Scan(&oldUntil)
	if renews != old || state != "pending" || purpose != "Nightly uptime (renewal of "+old[:8]+")" || from != oldUntil-86400 || until != from+14*86400 {
		t.Fatalf("renewal row %q %q %q %d..%d (old until %d)", renews, state, purpose, from, until, oldUntil)
	}
	var actor, data string
	if err := sw.f.DB.QueryRow("SELECT actor, data FROM audit_log WHERE action = 'standing.renew' AND object_ref = ?", id).Scan(&actor, &data); err != nil || actor != "user:"+sw.admin.id || !strings.Contains(data, old) {
		t.Fatalf("audit %q %s %v", actor, data, err)
	}
	// The old page: the pending renewal with how to sign it; no second Renew.
	_, page = sw.b.get("/standing/" + old)
	for _, want := range []string{"Renewal pending signature", "mmp-approve approve " + id, `href="/approvals/` + id + `"`} {
		if !strings.Contains(page, want) {
			t.Errorf("old page lacks %q", want)
		}
	}
	if strings.Contains(page, "/renew") {
		t.Error("Renew still offered while a renewal is pending")
	}
	// The new page: what it renews and its pending state.
	if _, page = sw.b.get("/standing/" + id); !strings.Contains(page, "Renews") || !strings.Contains(page, `href="/standing/`+old+`"`) {
		t.Fatalf("new page:\n%s", page)
	}
	// The list: the old row says a renewal is pending, the new one what it renews, and the old one isn't flagged expiring any more.
	_, list := sw.b.get("/standing")
	if !strings.Contains(list, "Renewal pending") || !strings.Contains(list, "Renews") {
		t.Fatalf("list:\n%s", list)
	}
	// A second renewal is refused (409), nothing new is stored.
	if code, _, body := sw.renew(sw.b, old, ""); code != 409 || !strings.Contains(sw.text(body), "already has a renewal") {
		t.Fatalf("second renewal: %d\n%s", code, body)
	}
	// Renewing the unsigned renewal itself: refused.
	if code, _, body := sw.renew(sw.b, id, ""); code != 409 || !strings.Contains(body, "pending") {
		t.Fatalf("renewal of a pending one: %d\n%s", code, body)
	}
	for _, bad := range []string{"0", "91", "x", "-3", "1.5"} {
		if code, _, _ := sw.renew(sw.b, old, bad); code != 400 {
			t.Errorf("days %q: %d", bad, code)
		}
	}
	if code, _, _ := sw.renew(sw.b, "01a00000-0000-7000-8000-0000000000ee", ""); code != 404 {
		t.Errorf("unknown: %d", code)
	}
	if sw.count("SELECT COUNT(*) FROM standing_approvals WHERE renews IS NOT NULL") != 1 || sw.count("SELECT COUNT(*) FROM audit_log WHERE action = 'standing.renew'") != 1 {
		t.Fatal("a refused renewal changed something")
	}
}

func TestStandingReplacedByAfterHandOver(t *testing.T) {
	sw := newSchedWorld(t)
	// Ends in 12 hours: the renewal starts now.
	r0, _, err := (&standingstore.Store{DB: sw.f.DB, InstallationID: sw.f.Installation}).Create(sw.ctx, payload.StandingApproval{Purpose: "Nightly uptime",
		Tasks: []payload.StandingTask{{TaskID: "lab.uptime"}}, DeviceIDs: []string{sw.f.DeviceID}, MaxJobsPerDevicePerDay: 2,
		ValidFrom: time.Now().Add(-20 * 24 * time.Hour).Unix(), ValidUntil: time.Now().Add(12 * time.Hour).Unix()}, "admin:root")
	if err != nil {
		t.Fatal(err)
	}
	old := r0.StandingID
	sw.f.DB.Exec("UPDATE standing_approvals SET state = 'active', approvers = JSON_ARRAY(?) WHERE standing_id = ?", sw.admin.id, old)
	sched := sw.create("uses-it", func(v url.Values) { v.Set("standing", old) })
	_, _, _ = sw.renew(sw.b, old, "")
	var id string
	sw.f.DB.QueryRow("SELECT standing_id FROM standing_approvals WHERE renews = ?", old).Scan(&id)
	sw.f.DB.Exec("UPDATE standing_approvals SET state = 'active', approvers = JSON_ARRAY(?) WHERE standing_id = ?", sw.admin.id, id)
	r, err := (&standingwatch.Watcher{DB: sw.f.DB, Now: func() time.Time { return time.Now().Add(time.Minute) }}).Tick(sw.ctx)
	if err != nil || r.Moved != 1 {
		t.Fatalf("%+v %v", r, err)
	}
	if _, page := sw.b.get("/standing/" + old); !strings.Contains(page, "Replaced by") || !strings.Contains(page, `href="/standing/`+id+`"`) {
		t.Fatalf("old page:\n%s", page)
	}
	if _, page := sw.b.get("/schedules/" + sched); !strings.Contains(page, id[:8]) {
		t.Errorf("the schedule page doesn't name the new approval")
	}
	if _, list := sw.b.get("/standing"); !strings.Contains(list, "Replaced by") {
		t.Errorf("list lacks Replaced by")
	}
	_, audit := sw.b.get("/audit?action=schedule.standing_moved")
	if !strings.Contains(audit, "schedule.standing_moved") || !strings.Contains(audit, "server") {
		t.Errorf("audit page:\n%s", audit)
	}
}

func TestStandingRenewalSignedNotYetValid(t *testing.T) {
	sw := newSchedWorld(t)
	old := sw.expiring("Nightly uptime", 3)
	sw.create("uses-it", func(v url.Values) { v.Set("standing", old) })
	_, page := sw.b.get("/standing/" + old)
	// The Renew form shows the dates before the click: 24 hours before the end, as long as this one.
	if !strings.Contains(page, "Renewal runs") || !strings.Contains(page, "24 hours before this one ends") {
		t.Fatalf("renew form lacks the resulting dates:\n%s", page)
	}
	sw.renew(sw.b, old, "")
	var id string
	sw.f.DB.QueryRow("SELECT standing_id FROM standing_approvals WHERE renews = ?", old).Scan(&id)
	sw.f.DB.Exec("UPDATE standing_approvals SET state = 'active', approvers = JSON_ARRAY(?) WHERE standing_id = ?", sw.admin.id, id)
	r, err := (&standingwatch.Watcher{DB: sw.f.DB, Now: func() time.Time { return time.Now().Add(time.Minute) }}).Tick(sw.ctx)
	if err != nil || r.Moved != 0 {
		t.Fatalf("a renewal that starts a day before the old one ends moved early: %+v %v", r, err)
	}
	// Signed but not valid yet: the old page says when it starts, and it isn't flagged expiring.
	_, page = sw.b.get("/standing/" + old)
	if !strings.Contains(page, "signed, starts") || strings.Contains(page, "no renewal yet") || strings.Contains(page, "tone-warn") {
		t.Fatalf("old page, renewal signed but not valid yet:\n%s", page)
	}
	if _, list := sw.b.get("/standing"); !strings.Contains(list, "Renewal signed, starts") {
		t.Fatalf("list:\n%s", list)
	}
}

func TestStandingListExpiresColumnAndOption(t *testing.T) {
	sw := newSchedWorld(t)
	soon := sw.expiring("Ends soon", 3)
	far := sw.expiring("Ends far off", 40)
	_, list := sw.b.get("/standing")
	row := func(id string) string {
		i := strings.Index(list, "/standing/"+id)
		j := strings.Index(list[i:], "</tr>")
		return list[i : i+j]
	}
	if !strings.Contains(list, "<th>Expires</th>") || !strings.Contains(row(soon), "expiring") || !strings.Contains(row(soon), "pill tone-warn") || strings.Contains(row(far), "tone-warn") {
		t.Fatalf("expires column:\n%s", list)
	}
	if !strings.Contains(list, `name="days" value="7"`) {
		t.Fatalf("option form without the default 7:\n%s", list)
	}
	// Widen the window to 60 days: the far one is flagged too; the change is audited with old and new.
	if resp, body := sw.b.post("/options/standing-warn-days", url.Values{"days": {"60"}}, nil, false); resp.StatusCode != 303 {
		t.Fatalf("set: %d\n%s", resp.StatusCode, body)
	}
	if _, list = sw.b.get("/standing"); !strings.Contains(row(far), "tone-warn") || !strings.Contains(list, `value="60"`) {
		t.Fatalf("after 60:\n%s", list)
	}
	var actor, data string
	if err := sw.f.DB.QueryRow("SELECT actor, data FROM audit_log WHERE action = 'option.set' AND object_ref = 'standing_warn_days'").Scan(&actor, &data); err != nil ||
		actor != "user:"+sw.admin.id || !strings.Contains(data, `"old":7`) || !strings.Contains(data, `"value":60`) {
		t.Fatalf("audit %q %s %v", actor, data, err)
	}
	for _, bad := range []string{"0", "61", "abc", "", "7.5"} {
		if resp, _ := sw.b.post("/options/standing-warn-days", url.Values{"days": {bad}}, nil, false); resp.StatusCode != 400 {
			t.Errorf("days %q: %d", bad, resp.StatusCode)
		}
	}
	if resp, _ := sw.b.post("/options/standing-warn-days", url.Values{"days": {"9"}}, nil, true); resp.StatusCode != 403 {
		t.Errorf("without CSRF: %d", resp.StatusCode)
	}
	if n, _ := standingwatch.WarnDays(sw.ctx, sw.f.DB); n != 60 {
		t.Fatalf("stored %d", n)
	}
	// The Overview counts them; the notification recipients can filter on the new alert kinds.
	_, dash := sw.b.get("/")
	if !strings.Contains(dash, "standing approvals expire within 60 days") || !strings.Contains(dash, `href="/standing?state=active"`) {
		t.Fatalf("overview:\n%s", dash)
	}
	_, notif := sw.b.get("/notifications")
	for _, k := range []string{"standing_expiring", "standing_expired", "standing_handover_blocked"} {
		if !strings.Contains(notif, k) {
			t.Errorf("notification kinds lack %s", k)
		}
	}
}

func TestStandingAlertsOnAlertsPage(t *testing.T) {
	sw := newSchedWorld(t)
	id := sw.expiring("Ends soon", 2)
	sw.create("dependent", func(v url.Values) { v.Set("standing", id) })
	if _, err := (&standingwatch.Watcher{DB: sw.f.DB, Now: time.Now}).Tick(sw.ctx); err != nil {
		t.Fatal(err)
	}
	_, page := sw.b.get("/alerts")
	if !strings.Contains(page, "standing_expiring") || !strings.Contains(sw.text(page), "schedule dependent") || !strings.Contains(page, `href="/standing/`+id+`"`) {
		t.Fatalf("alerts page:\n%s", page)
	}
}

func TestStandingRenewPermissions(t *testing.T) {
	sw := newSchedWorld(t)
	id := sw.expiring("Guarded", 3)
	sw.f.DB.Exec("INSERT INTO roles (role_id, description) VALUES ('devices-only', 'x')")
	sw.f.DB.Exec("INSERT INTO role_permissions (role_id, action, task_scope, device_scope) VALUES ('devices-only', 'manage-devices', '*', '*')")
	for _, who := range []struct{ name, role string }{{"opal", "operator"}, {"anna", "approver"}} {
		b := sw.signedIn(sw.user(who.name, "login", who.role))
		_, page := b.get("/standing/" + id)
		if strings.Contains(page, "/renew") {
			t.Errorf("%s sees the Renew form", who.name)
		}
		if resp, _ := b.post("/standing/"+id+"/renew", url.Values{}, nil, false); resp.StatusCode != 403 {
			t.Errorf("%s POST renew: %d", who.name, resp.StatusCode)
		}
		if resp, _ := b.post("/options/standing-warn-days", url.Values{"days": {"9"}}, nil, false); resp.StatusCode != 403 {
			t.Errorf("%s POST option: %d", who.name, resp.StatusCode)
		}
		_, list := b.get("/standing")
		if strings.Contains(list, "standing-warn-days") {
			t.Errorf("%s sees the option form", who.name)
		}
	}
	if sw.count("SELECT COUNT(*) FROM standing_approvals WHERE renews IS NOT NULL") != 0 {
		t.Fatal("a refused request renewed")
	}
	if sw.count("SELECT COUNT(*) FROM audit_log WHERE action = 'access.denied' AND object_ref LIKE 'POST /standing/%'") == 0 {
		t.Error("no denied renewal in the audit log")
	}
	// manage-devices is the permission (with the step-up): a user with only that can renew, and set the option.
	b := sw.signedIn(sw.user("dora", "login", "devices-only"))
	if code, _, body := sw.renew(b, id, ""); code != 303 {
		t.Fatalf("manage-devices renew: %d\n%s", code, body)
	}
	if resp, _ := b.post("/options/standing-warn-days", url.Values{"days": {"9"}}, nil, false); resp.StatusCode != 303 {
		t.Fatalf("manage-devices option: %d", resp.StatusCode)
	}
}

func TestStandingRenewCSRFAndStepUp(t *testing.T) {
	sw := newSchedWorld(t)
	b := sw.b
	id := sw.expiring("Needs step-up", 3)
	if code, _, _ := sw.renewNoCSRF(b, id); code != 403 {
		t.Errorf("no CSRF token: %d", code)
	}
	b.origin = "https://evil.example"
	if code, _, _ := sw.renew(b, id, ""); code != 403 {
		t.Errorf("another origin: %d", code)
	}
	b.origin = origin
	if sw.count("SELECT COUNT(*) FROM standing_approvals WHERE renews IS NOT NULL") != 0 {
		t.Fatal("a request without a valid CSRF token renewed")
	}
	// Six minutes after the sign-in: a step-up first; the form is kept and finished from /resume.
	sw.now = sw.now.Add(6 * time.Minute)
	resp, body := b.post("/standing/"+id+"/renew", url.Values{"days": {"20"}}, nil, false)
	back := regexp.MustCompile(`data-back="/resume/([0-9a-f-]{36})"`).FindStringSubmatch(body)
	if resp.StatusCode != 403 || back == nil || !strings.Contains(body, "stepup-button") || sw.count("SELECT COUNT(*) FROM standing_approvals WHERE renews IS NOT NULL") != 0 {
		t.Fatalf("stale sign-in: %d\n%s", resp.StatusCode, body)
	}
	if c := b.stepUp(sw.admin); c != 200 {
		t.Fatalf("step-up: %d", c)
	}
	if _, page := b.get("/resume/" + back[1]); !strings.Contains(page, "Renew the standing approval") || !strings.Contains(page, "Needs step-up") {
		t.Fatalf("resume page:\n%s", page)
	}
	if resp, _ := b.post("/resume/"+back[1], nil, nil, false); resp.StatusCode != 303 || sw.count("SELECT COUNT(*) FROM standing_approvals WHERE renews = ?", id) != 1 {
		t.Fatalf("resume: %d", resp.StatusCode)
	}
	var from, until, oldUntil int64
	sw.f.DB.QueryRow("SELECT valid_from, valid_until FROM standing_approvals WHERE renews = ?", id).Scan(&from, &until)
	sw.f.DB.QueryRow("SELECT valid_until FROM standing_approvals WHERE standing_id = ?", id).Scan(&oldUntil)
	if from != oldUntil-86400 || until != from+20*86400 {
		t.Fatalf("the resumed form kept its days: %d vs %d", until, oldUntil)
	}
}

func (sw *schedWorld) renewNoCSRF(b *browser, id string) (int, string, string) {
	resp, body := b.post("/standing/"+id+"/renew", url.Values{}, nil, true)
	return resp.StatusCode, resp.Header.Get("Location"), body
}

func TestStandingRenewEscaping(t *testing.T) {
	sw := newSchedWorld(t)
	id := sw.expiring(`<script>alert(1)</script> "x"`, 3)
	sw.renew(sw.b, id, "")
	for _, p := range []string{"/standing", "/standing/" + id} {
		if _, body := sw.b.get(p); strings.Contains(body, "<script>alert(1)") {
			t.Errorf("%s: purpose not escaped", p)
		}
	}
}
