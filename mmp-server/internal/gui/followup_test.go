// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui_test

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"mmp/server/internal/patchstate"
)

// The option "scan a device after an update install" on Groups and settings: shown to everyone with the page, changed
// only with manage-devices, a CSRF token and the GUI's origin; audited.
func TestScanAfterInstallOption(t *testing.T) {
	p := newPatchWorld(t)
	op, admin := p.signedIn(p.user("carol", "login", "operator")), p.signedIn(p.user("olle", "both", "admin"))
	_, body := op.get("/groups")
	if strings.Contains(body, `action="/options/scan-after-install"`) || !strings.Contains(body, "after an update install: <strong>on</strong>") {
		t.Error("the operator's Groups page")
	}
	_, body = admin.get("/groups")
	if !strings.Contains(body, `action="/options/scan-after-install"`) || !strings.Contains(body, `name="on" value="1" checked`) {
		t.Error("the admin's Groups page lacks the ticked box")
	}
	off := url.Values{}
	if resp, _ := op.post("/options/scan-after-install", off, nil, false); resp.StatusCode != 403 {
		t.Errorf("operator turns it off: %d", resp.StatusCode)
	}
	if resp, _ := admin.post("/options/scan-after-install", off, nil, true); resp.StatusCode != 403 {
		t.Errorf("without a CSRF token: %d", resp.StatusCode)
	}
	bad := p.signedIn(p.user("mallory", "both", "admin"))
	bad.origin = "https://evil.example.test"
	if resp, _ := bad.post("/options/scan-after-install", off, nil, false); resp.StatusCode != 403 {
		t.Errorf("from another origin: %d", resp.StatusCode)
	}
	if on, _ := patchstate.ScanAfterInstall(p.ctx, p.f.DB); !on {
		t.Fatal("a refused request turned it off")
	}
	resp, _ := admin.post("/options/scan-after-install", off, nil, false) // the box unticked: no value sent
	if resp.StatusCode != 303 || !strings.HasPrefix(resp.Header.Get("Location"), "/groups?done=") {
		t.Fatalf("turn off: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if on, _ := patchstate.ScanAfterInstall(p.ctx, p.f.DB); on {
		t.Fatal("still on")
	}
	_, body = admin.get("/groups")
	if !strings.Contains(body, `name="on" value="1">`) {
		t.Error("the box is still ticked")
	}
	if resp, _ := admin.post("/options/scan-after-install", url.Values{"on": {"1"}}, nil, false); resp.StatusCode != 303 {
		t.Errorf("turn on: %d", resp.StatusCode)
	}
	var n int
	p.f.DB.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'option.set' AND object_ref = 'scan_after_install' AND actor LIKE 'user:%'").Scan(&n)
	if on, _ := patchstate.ScanAfterInstall(p.ctx, p.f.DB); !on || n != 2 {
		t.Fatalf("on %v, %d audit rows", on, n)
	}
}

// The job pages: the install names the scan that followed it (linked by name) or why none was created; the scan says
// it is a follow-up of the install, in the job list too. Host names and notes are escaped.
func TestFollowUpJobPages(t *testing.T) {
	p := newPatchWorld(t)
	p.admin().Exec("UPDATE devices SET hostname_reported = '<b>WIN11-HOST</b>' WHERE device_id = ?", p.win)
	b := p.signedIn(p.user("olle", "both", "admin"))
	now := time.Now().Unix()
	inst := p.postResult("lab.patch.wua.install", p.win, p.winKey, "finished", now-100, wuaInstallResult("KB5000001"))
	_, body := b.get("/jobs/" + inst)
	if !strings.Contains(body, "A scan of the device will follow") {
		t.Error("the open wish isn't shown")
	}
	f := &patchstate.FollowUps{DB: p.f.DB, Creator: p.f.Creator, Now: time.Now}
	if n, err := f.Tick(p.ctx); err != nil || n != 1 {
		t.Fatalf("tick: %d %v", n, err)
	}
	var scan string
	p.f.DB.QueryRow("SELECT job_id FROM jobs WHERE origin = 'followup' AND origin_ref = ?", "followup:"+inst).Scan(&scan)
	_, body = b.get("/jobs/" + inst)
	if !strings.Contains(body, `Followed by the scan: <a href="/jobs/`+scan+`">wua.scan on &lt;b&gt;WIN11-HOST&lt;/b&gt;</a>`) {
		t.Errorf("the install's page doesn't link the scan:\n%s", between(body, `<div id="job"`, "<ol"))
	}
	_, body = b.get("/jobs/" + scan)
	for _, want := range []string{`<a href="/jobs/` + inst + `">Follow-up of wua.install on &lt;b&gt;WIN11-HOST&lt;/b&gt;</a>`,
		"Scan after the update install", "the server, after wua.install on &lt;b&gt;WIN11-HOST&lt;/b&gt;"} {
		if !strings.Contains(body, want) {
			t.Errorf("the scan's page lacks %q", want)
		}
	}
	if strings.Contains(body, "<b>WIN11-HOST</b>") {
		t.Error("an unescaped host name")
	}
	_, body = b.get("/jobs?device=" + p.win)
	if !strings.Contains(body, `<a href="/jobs/`+inst+`">Follow-up of wua.install on &lt;b&gt;WIN11-HOST&lt;/b&gt;</a>`) {
		t.Error("the job list's Part of")
	}
	// Why none was created, escaped.
	up := p.postResult("lab.patch.pkg.upgrade", p.lin, p.f.ExecutorPriv, "finished", now-50, pkgUpgradeResult())
	p.admin().Exec("UPDATE scan_followups SET state = 'skipped', note = '<script>alert(1)</script>' WHERE trigger_job = ?", up)
	_, body = b.get("/jobs/" + up)
	if !strings.Contains(body, "No scan was created after this job: &lt;script&gt;alert(1)&lt;/script&gt;.") {
		t.Errorf("the reason isn't shown escaped:\n%s", between(body, `<div id="job"`, "<ol"))
	}
	// A job that wanted no scan has no such line.
	if _, body = b.get("/jobs/" + scan); strings.Contains(body, "No scan was created") || strings.Contains(body, "Followed by") {
		t.Error("the scan's own page has a follow-up line")
	}
}

// between is the part of s from the first a to the next b after it (for failure messages).
func between(s, a, b string) string {
	i := strings.Index(s, a)
	if i < 0 {
		return ""
	}
	j := strings.Index(s[i:], b)
	if j < 0 {
		return s[i:]
	}
	return s[i : i+j]
}
