// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui_test

import (
	"crypto/ed25519"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"mmp/server/internal/patchstate"
	"mmp/server/internal/software"
)

// patchWorld has the four patch tasks, a Windows device and a Linux device (the fixture's own, host name "test").
type patchWorld struct {
	*world
	win, lin string
	winKey   ed25519.PrivateKey
}

func newPatchWorld(t *testing.T) *patchWorld {
	w := newWorld(t, patchTasks()...)
	p := &patchWorld{world: w, lin: w.f.DeviceID}
	p.win, p.winKey = w.f.AddDevice(t, "WIN11-HOST", "windows")
	w.admin().Exec("UPDATE devices SET hostname_reported = 'ubuntu-host' WHERE device_id = ?", p.lin)
	w.admin().Exec("UPDATE devices SET hostname_reported = 'WIN11-HOST' WHERE device_id = ?", p.win)
	return p
}

// seed: WIN11-HOST missed 214 updates of which 100 are listed (counts say so); ubuntu-host can't tell security updates apart.
func (p *patchWorld) seed() {
	now := time.Now().Unix()
	var rows []map[string]any
	for i := range 100 {
		rows = append(rows, wuaRow(i+1, fmt.Sprintf("Cumulative update %d", i+1), "Important"))
	}
	rows[0] = wuaRow(1, "Cumulative update for the OS", "Critical")
	p.postResult("lab.patch.wua.scan", p.win, p.winKey, "finished", now-600, wuaScanResult(true,
		map[string]any{"critical": 9, "important": 150, "moderate": 40, "low": 10, "unrated": 5}, rows...))
	p.postInventory(p.win, p.winKey, 1, now-300, winInventory(2000, true, "KB5000001"))
	p.postResult("lab.patch.pkg.list", p.lin, p.f.ExecutorPriv, "finished", now-600, pkgListResult(false, pkgRow("openssl", true), pkgRow("vim", false)))
	p.postInventory(p.lin, p.f.ExecutorPriv, 1, now-300, linInventory("ubuntu", "24.04", "6.8.0-40-generic", false))
}

var cntRe = regexp.MustCompile(`href="/updates"[^>]*>Updates <span class="cnt">(\d+)</span>`)

// The Updates page: both views, the numbers as patchstate stores them (exact counts with the list cut, "unknown" where
// Linux can't tell, a dash where a number doesn't apply), the filters, the sidebar count, and the links into the New job form.
func TestUpdatesPage(t *testing.T) {
	p := newPatchWorld(t)
	p.seed()
	b := p.signedIn(p.user("olle", "both", "admin"))
	resp, body := b.get("/updates")
	if resp.StatusCode != 200 {
		t.Fatalf("/updates: %d\n%s", resp.StatusCode, body)
	}
	for _, want := range []string{"WIN11-HOST", "ubuntu-host", "Missing critical security", "Critical security", "Non-security", "First 100 of 214 listed", `<td class="num">9</td><td class="num">200</td><td class="num">5</td>`,
		`<td class="num">–</td><td class="num">unknown</td><td class="num">2</td>`, "WSUS", "https://wsus.example.test:8531", `action="/jobs/new"`,
		`name="do" value="install"`, `name="do" value="scan"`, "Windows 11 Pro 24H2", "build 10.0.26100.2000", `<td>Pending</td>`,
		"The repositories don&#39;t say which updates are security updates", "more than 3 days old"} {
		if !strings.Contains(body, want) {
			t.Errorf("/updates lacks %q", want)
		}
	}
	if m := cntRe.FindStringSubmatch(body); m == nil || m[1] != "2" {
		t.Errorf("sidebar count %v, want 2 devices that aren't up to date", m)
	}
	// Both devices are listed with a checkbox that carries the device ID.
	for _, id := range []string{p.win, p.lin} {
		if !strings.Contains(body, `name="device" value="`+id+`"`) {
			t.Errorf("no checkbox for %s", id)
		}
	}
	// Filters: the critical chip keeps the Windows device only; the text filter finds a device by a KB it misses.
	_, body = b.get("/updates?f=critical")
	if !strings.Contains(body, "WIN11-HOST") || strings.Contains(body, "ubuntu-host") {
		t.Error("the critical filter doesn't keep only the device missing critical updates")
	}
	_, body = b.get("/updates?q=KB5000042")
	if !strings.Contains(body, "WIN11-HOST") || strings.Contains(body, "ubuntu-host") {
		t.Error("the text filter doesn't find a device by a KB it misses")
	}
	_, body = b.get("/updates?q=no-such-thing")
	if !strings.Contains(body, "No device matches.") {
		t.Error("an empty result isn't said")
	}
	// By update: the Windows update names its KB and device; packages show the manager and the unknown security flag.
	_, body = b.get("/updates?view=update")
	for _, want := range []string{"Cumulative update for the OS", "KB5000001", "Critical", "openssl", "apt", "Unknown", "WIN11-HOST", "Maybe"} {
		if !strings.Contains(body, want) {
			t.Errorf("by update lacks %q", want)
		}
	}
	_, body = b.get("/updates?view=update&f=critical")
	if !strings.Contains(body, "Cumulative update for the OS") || strings.Contains(body, "openssl") || strings.Contains(body, "Cumulative update 2<") {
		t.Error("the critical filter of the update view")
	}
	// A scan older than the option is "too old", and its list leaves the update view.
	p.admin().Exec("UPDATE device_scan SET scanned_at = ? WHERE device_id = ?", p.now.Unix()-5*86400-60, p.win) // relative to the GUI's clock
	_, body = b.get("/updates")
	if !strings.Contains(body, "Scan too old") || !strings.Contains(body, "Last scan 5 days ago") {
		t.Error("a 5 day old scan isn't shown as too old")
	}
	_, body = b.get("/updates?view=update")
	if strings.Contains(body, "Cumulative update for the OS") || !strings.Contains(body, "isn't counted here") {
		t.Error("the update list of a device whose scan is too old is still shown")
	}
	if err := patchstate.SetOption(p.ctx, p.f.DB, "test", 7*86400); err != nil {
		t.Fatal(err)
	}
	_, body = b.get("/updates")
	if strings.Contains(body, `title="scan_too_old"`) || !strings.Contains(body, `title="missing_critical"`) {
		t.Error("the option isn't applied: a 5 day old scan is still too old with 7 days")
	}
	if !strings.Contains(body, "more than 7 days old") {
		t.Error("the page doesn't state the option in days")
	}
}

// Without the counts of a newer client a truncated list is only a lower bound: the numbers get a plus sign.
func TestUpdatesLowerBound(t *testing.T) {
	p := newPatchWorld(t)
	var rows []map[string]any
	for i := range 100 {
		rows = append(rows, wuaRow(i+1, fmt.Sprintf("Update %d", i+1), "Important"))
	}
	p.postResult("lab.patch.wua.scan", p.win, p.winKey, "finished", time.Now().Unix()-60, wuaScanResult(true, nil, rows...))
	b := p.signedIn(p.user("olle", "both", "admin"))
	_, body := b.get("/updates")
	if !strings.Contains(body, `<td class="num">0&#43;</td><td class="num">100&#43;</td><td class="num">0&#43;</td>`) || !strings.Contains(body, "First 100 listed, more are missing") {
		t.Errorf("lower bounds not marked:\n%s", body)
	}
	_, body = b.get("/devices/" + p.win + "?tab=updates")
	if !strings.Contains(body, "100&#43; missing · 0&#43; critical security, 100&#43; security, 0&#43; non-security") || !strings.Contains(body, "lower bounds") {
		t.Error("the device page doesn't mark lower bounds")
	}
}

// The device page: tabs, the missing list, installed KBs with their job, OS changes, repositories (Linux), the chart.
func TestDeviceUpdatesTab(t *testing.T) {
	p := newPatchWorld(t)
	p.seed()
	now := time.Now().Unix()
	// An older scan, an install of KB5000007 that the next inventory shows, a build change.
	p.postInventory(p.win, p.winKey, 2, now-100, winInventory(3000, false, "KB5000001", "KB5000007"))
	p.postResult("lab.patch.wua.install", p.win, p.winKey, "finished", now-200, wuaInstallResult("KB5000007"))
	repo := map[string]any{"id": "ubuntu-security", "manager": "apt", "url": "https://security.ubuntu.example.test/ubuntu", "revision": 1, "revision_source": "date",
		"signed_metadata": true, "class": "update", "age_s": 7200}
	p.postInventory(p.lin, p.f.ExecutorPriv, 2, now-100, linInventory("ubuntu", "24.04", "6.8.0-41-generic", true, repo))
	b := p.signedIn(p.user("olle", "both", "admin"))

	_, body := b.get("/devices/" + p.win)
	for _, want := range []string{`class="tabs"`, `href="/devices/` + p.win + `?tab=updates"`, "Operating system and updates", "Technical details (IDs, keys and the raw inventory)", "Missing critical"} {
		if !strings.Contains(body, want) {
			t.Errorf("summary lacks %q", want)
		}
	}
	if strings.Contains(body, "<h2>Inventory (newest") {
		t.Error("the raw inventory is still a section of the summary")
	}
	_, body = b.get("/devices/" + p.win + "?tab=updates")
	for _, want := range []string{"Cumulative update for the OS", "KB5000001", "Important", "50.0 MB", "Maybe", "214 updates", "9 critical security, 200 security, 5 non-security", "Only the first 100 of 214",
		"Installed updates", "Present at the first inventory", "Job: ", "installed ", "Build 10.0.26100.2000 → 10.0.26100.3000", "<svg", `width="`, `height="`, `role="img"`,
		"<desc", "Bar chart, one bar per day", "Today", "Scan now", "Install security updates…", `?device=` + p.win + `&amp;do=scan`, "WSUS"} {
		if !strings.Contains(body, want) {
			t.Errorf("updates tab lacks %q", want)
		}
	}
	if m := regexp.MustCompile(`<a href="/jobs/[0-9a-f-]{36}">Job: [^<]*</a>`).FindString(body); m == "" {
		t.Error("the KB installed by a job doesn't link to it")
	}
	_, body = b.get("/devices/" + p.lin + "?tab=updates")
	for _, want := range []string{"Package", "openssl", "1.0-2", "Not known", "Repositories", "ubuntu-security", "https://security.ubuntu.example.test/ubuntu", "Kernel 6.8.0-40-generic → 6.8.0-41-generic",
		"security unknown", "apt"} {
		if !strings.Contains(body, want) {
			t.Errorf("Linux updates tab lacks %q", want)
		}
	}
	if strings.Contains(body, "Installed updates") {
		t.Error("a Linux device shows installed Windows updates")
	}
	// An install after the scan says the list is stale.
	p.postResult("lab.patch.pkg.upgrade", p.lin, p.f.ExecutorPriv, "finished", now-50, pkgUpgradeResult())
	_, body = b.get("/updates")
	if !strings.Contains(body, "Installed since the scan – scan again") {
		t.Error("an install since the scan isn't shown")
	}
	// Unknown device id: the existing not-found page.
	if resp, _ := b.get("/devices/01928f3e-0000-7000-8000-0000000000dd?tab=updates"); resp.StatusCode != 404 {
		t.Errorf("unknown device: %d", resp.StatusCode)
	}
}

// What devices send is text: hostile host names, update titles, package names, KBs and repository URLs (put in the
// tables directly, past the schema checks of intake) never become markup or an attribute.
func TestUpdatesEscaping(t *testing.T) {
	p := newPatchWorld(t)
	p.seed()
	const evil = `<script>alert("x")</script>`
	const img = `<img src=x onerror=alert(1)>`
	db := p.admin()
	db.Exec("UPDATE devices SET hostname_reported = ? WHERE device_id = ?", img, p.lin)
	db.Exec("UPDATE device_missing SET title = ?, kb = ?, categories = JSON_ARRAY(?) WHERE device_id = ? AND ord = 0", evil, `KB<b>1</b>`, img, p.win)
	db.Exec("UPDATE device_missing SET name = ?, from_version = ?, to_version = ? WHERE device_id = ? AND ord = 0", img, evil, `<b>9</b>`, p.lin)
	db.Exec("UPDATE device_kbs SET kb = ? WHERE device_id = ?", `KB<i>7</i>`, p.win)
	db.Exec("UPDATE device_scan SET source_endpoint = ?, last_failed_at = ?, last_failure = ? WHERE device_id = ?", evil, time.Now().Unix(), img, p.win)
	db.Exec("UPDATE device_os SET kernel = ?, product_name = ? WHERE device_id IN (?, ?)", img, evil, p.lin, p.win)
	repos := fmt.Sprintf(`{"repos": [{"id": %q, "manager": "apt", "url": %q, "revision": 1, "class": "update", "signed_metadata": false, "age_s": 5, "freshness_flags": [%q]}]}`,
		img, evil, evil)
	db.Exec("UPDATE inventory_latest SET sections = ? WHERE device_id = ?", repos, p.lin)
	b := p.signedIn(p.user("olle", "both", "admin"))
	for _, path := range []string{"/updates", "/updates?view=update", "/updates?q=" + url.QueryEscape(evil), "/devices/" + p.lin, "/devices/" + p.lin + "?tab=updates",
		"/devices/" + p.win, "/devices/" + p.win + "?tab=updates", "/jobs/new?do=scan&device=" + p.lin, "/"} {
		resp, body := b.get(path)
		if resp.StatusCode != 200 {
			t.Errorf("%s: %d", path, resp.StatusCode)
			continue
		}
		for _, raw := range []string{`<script>alert("x")`, `<img src=x`, `<b>`, `<i>7`} {
			if strings.Contains(body, raw) {
				t.Errorf("%s: unescaped %q", path, raw)
			}
		}
		if eventAttr.MatchString(body) || styleAttr.MatchString(body) {
			t.Errorf("%s: an event handler or style attribute", path)
		}
	}
	_, body := b.get("/updates")
	if !strings.Contains(body, "&lt;img src=x onerror=alert(1)&gt;") {
		t.Error("the host name isn't shown escaped on the Updates page")
	}
	_, body = b.get("/updates?view=update")
	for _, want := range []string{"&lt;script&gt;alert(&#34;x&#34;)&lt;/script&gt;", "KB&lt;b&gt;1&lt;/b&gt;", "&lt;img src=x onerror=alert(1)&gt;"} {
		if !strings.Contains(body, want) {
			t.Errorf("by update lacks the escaped %q", want)
		}
	}
	_, body = b.get("/devices/" + p.win + "?tab=updates")
	for _, want := range []string{"KB&lt;i&gt;7&lt;/i&gt;", "&lt;script&gt;alert(&#34;x&#34;)&lt;/script&gt;"} {
		if !strings.Contains(body, want) {
			t.Errorf("device updates tab lacks the escaped %q", want)
		}
	}
	_, body = b.get("/devices/" + p.lin + "?tab=updates")
	if !strings.Contains(body, "&lt;img src=x onerror=alert(1)&gt;") || !strings.Contains(body, "Repositories") {
		t.Error("the Linux tab lacks the escaped package name or repository")
	}
}

// Who may see and change what: the pages need run, the option needs manage-devices, a CSRF token and a sensible value; the
// change is audited.
func TestUpdatesPermissionsAndOption(t *testing.T) {
	p := newPatchWorld(t)
	p.seed()
	op, nobody, admin := p.signedIn(p.user("carol", "login", "operator")), p.signedIn(p.user("ann", "login")), p.signedIn(p.user("olle", "both", "admin"))
	for path, want := range map[string]int{"/updates": 200, "/devices/" + p.win + "?tab=updates": 200} {
		if resp, _ := op.get(path); resp.StatusCode != want {
			t.Errorf("operator %s: %d", path, resp.StatusCode)
		}
		if resp, _ := nobody.get(path); resp.StatusCode != 403 {
			t.Errorf("no roles %s: %d", path, resp.StatusCode)
		}
	}
	if _, body := nobody.get("/"); strings.Contains(body, `href="/updates"`) {
		t.Error("the navigation offers Updates to a user without run")
	}
	_, body := op.get("/")
	if !cntRe.MatchString(body) {
		t.Error("the sidebar has no Updates count")
	}
	// The form: the operator sees the value only; the admin gets the form with the value in days.
	_, body = op.get("/groups")
	if strings.Contains(body, `action="/options/scan-age"`) || !strings.Contains(body, "<strong>3 days</strong>") {
		t.Error("the operator's Groups page")
	}
	_, body = admin.get("/groups")
	if !strings.Contains(body, `action="/options/scan-age"`) || !strings.Contains(body, `name="days" value="3"`) {
		t.Error("the admin's Groups page lacks the form or shows the wrong value")
	}
	form := func(days string) url.Values { return url.Values{"days": {days}} }
	if resp, _ := op.post("/options/scan-age", form("5"), nil, false); resp.StatusCode != 403 {
		t.Errorf("operator sets the option: %d", resp.StatusCode)
	}
	if resp, _ := admin.post("/options/scan-age", form("5"), nil, true); resp.StatusCode != 403 {
		t.Errorf("without a CSRF token: %d", resp.StatusCode)
	}
	bad := p.signedIn(p.user("mallory", "both", "admin"))
	bad.origin = "https://evil.example.test"
	if resp, _ := bad.post("/options/scan-age", form("5"), nil, false); resp.StatusCode != 403 {
		t.Errorf("from another origin: %d", resp.StatusCode)
	}
	if v, _ := patchstate.Option(p.ctx, p.f.DB); v != patchstate.DefaultScanMaxAge {
		t.Fatalf("a refused request changed the option to %d", v)
	}
	for _, d := range []string{"", "x", "0", "0.5", "366", "-3", "NaN"} {
		if resp, _ := admin.post("/options/scan-age", form(d), nil, false); resp.StatusCode != 400 {
			t.Errorf("days %q: %d, want 400", d, resp.StatusCode)
		}
	}
	resp, _ := admin.post("/options/scan-age", form("5"), nil, false)
	if resp.StatusCode != 303 || !strings.HasPrefix(resp.Header.Get("Location"), "/groups?done=") {
		t.Fatalf("a good value: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if v, _ := patchstate.Option(p.ctx, p.f.DB); v != 5*86400 {
		t.Fatalf("option %d, want 5 days", v)
	}
	var n int
	p.f.DB.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'option.set' AND actor LIKE 'user:%'").Scan(&n)
	if n != 1 {
		t.Fatalf("audit rows for the option change: %d", n)
	}
	_, body = admin.get("/groups")
	if !strings.Contains(body, `name="days" value="5"`) {
		t.Error("the new value isn't shown")
	}
	if resp, _ := admin.post("/options/scan-age", form("1.5"), nil, false); resp.StatusCode != 303 {
		t.Errorf("1.5 days: %d", resp.StatusCode)
	}
	if v, _ := patchstate.Option(p.ctx, p.f.DB); v != 129600 {
		t.Fatalf("option %d, want 1.5 days", v)
	}
}

// The installed-software retention option on "Groups and settings": manage-devices only, days from 30 to 3650, audited,
// and a note while the worker has no retention account.
func TestSoftwareRetentionOption(t *testing.T) {
	p := newPatchWorld(t)
	op, admin := p.signedIn(p.user("carol", "login", "operator")), p.signedIn(p.user("olle", "both", "admin"))
	_, body := op.get("/groups")
	if strings.Contains(body, `action="/options/software-retention"`) || !strings.Contains(body, "<strong>180 days</strong>") {
		t.Error("the operator's Groups page")
	}
	_, body = admin.get("/groups")
	if !strings.Contains(body, `action="/options/software-retention"`) || !strings.Contains(body, `name="days" value="180" min="30" max="3650"`) {
		t.Error("the admin's Groups page lacks the form or shows the wrong value")
	}
	if !strings.Contains(body, "Pruning is off: no retention account is configured") {
		t.Error("no note that pruning is off")
	}
	p.g.RetentionAccount = true
	if _, body = admin.get("/groups"); strings.Contains(body, "Pruning is off") {
		t.Error("the note stays with a retention account")
	}
	form := func(days string) url.Values { return url.Values{"days": {days}} }
	if resp, _ := op.post("/options/software-retention", form("90"), nil, false); resp.StatusCode != 403 {
		t.Errorf("operator sets the option: %d", resp.StatusCode)
	}
	if resp, _ := admin.post("/options/software-retention", form("90"), nil, true); resp.StatusCode != 403 {
		t.Errorf("without a CSRF token: %d", resp.StatusCode)
	}
	for _, d := range []string{"", "x", "29", "29.9", "3651", "-30", "0", "NaN"} {
		if resp, _ := admin.post("/options/software-retention", form(d), nil, false); resp.StatusCode != 400 {
			t.Errorf("days %q: %d, want 400", d, resp.StatusCode)
		}
	}
	if v, _ := software.Retention(p.ctx, p.f.DB); v != software.DefaultRetention {
		t.Fatalf("a refused request changed the option to %d", v)
	}
	var n int
	p.f.DB.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'option.set'").Scan(&n)
	if n != 0 {
		t.Fatalf("refused requests were audited: %d", n)
	}
	resp, _ := admin.post("/options/software-retention", form("365"), nil, false)
	if resp.StatusCode != 303 || !strings.HasPrefix(resp.Header.Get("Location"), "/groups?done=") {
		t.Fatalf("a good value: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if v, _ := software.Retention(p.ctx, p.f.DB); v != 365*86400 {
		t.Fatalf("option %d, want 365 days", v)
	}
	var data string
	p.f.DB.QueryRow("SELECT data FROM audit_log WHERE action = 'option.set' AND actor LIKE 'user:%' AND object_ref = 'software_retention_s'").Scan(&data)
	if !strings.Contains(data, `"old": 15552000`) && !strings.Contains(data, `"old":15552000`) {
		t.Errorf("audit data %q", data)
	}
	if _, body = admin.get("/groups"); !strings.Contains(body, `name="days" value="365"`) {
		t.Error("the new value isn't shown")
	}
	// The scan-age option is untouched.
	if v, _ := patchstate.Option(p.ctx, p.f.DB); v != patchstate.DefaultScanMaxAge {
		t.Errorf("scan age changed: %d", v)
	}
	for _, d := range []string{"30", "3650"} {
		if resp, _ := admin.post("/options/software-retention", form(d), nil, false); resp.StatusCode != 303 {
			t.Errorf("days %s: %d", d, resp.StatusCode)
		}
	}
}

// The patch-status retention option on "Groups and settings": manage-devices only, days from 30 to 3650, audited, a note
// while the worker has no retention account, and independent of the other options.
func TestPatchRetentionOption(t *testing.T) {
	p := newPatchWorld(t)
	op, admin := p.signedIn(p.user("carol", "login", "operator")), p.signedIn(p.user("olle", "both", "admin"))
	_, body := op.get("/groups")
	if strings.Contains(body, `action="/options/patch-retention"`) || !strings.Contains(body, "patch-status history is kept for <strong>180 days</strong>") {
		t.Error("the operator's Groups page")
	}
	_, body = admin.get("/groups")
	if !strings.Contains(body, `action="/options/patch-retention"`) || !strings.Contains(body, `name="days" value="180" min="30" max="3650"`) {
		t.Error("the admin's Groups page lacks the form or shows the wrong value")
	}
	if !strings.Contains(body, "Pruning is off: no retention account is configured") {
		t.Error("no note that pruning is off")
	}
	p.g.RetentionAccount = true
	if _, body = admin.get("/groups"); strings.Contains(body, "Pruning is off") {
		t.Error("the note stays with a retention account")
	}
	form := func(days string) url.Values { return url.Values{"days": {days}} }
	if resp, _ := op.post("/options/patch-retention", form("90"), nil, false); resp.StatusCode != 403 {
		t.Errorf("operator sets the option: %d", resp.StatusCode)
	}
	if resp, _ := admin.post("/options/patch-retention", form("90"), nil, true); resp.StatusCode != 403 {
		t.Errorf("without a CSRF token: %d", resp.StatusCode)
	}
	for _, d := range []string{"", "x", "29", "29.9", "3651", "-30", "0", "NaN"} {
		if resp, _ := admin.post("/options/patch-retention", form(d), nil, false); resp.StatusCode != 400 {
			t.Errorf("days %q: %d, want 400", d, resp.StatusCode)
		}
	}
	if v, _ := patchstate.Retention(p.ctx, p.f.DB); v != patchstate.DefaultRetention {
		t.Fatalf("a refused request changed the option to %d", v)
	}
	var n int
	p.f.DB.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'option.set'").Scan(&n)
	if n != 0 {
		t.Fatalf("refused requests were audited: %d", n)
	}
	resp, _ := admin.post("/options/patch-retention", form("365"), nil, false)
	if resp.StatusCode != 303 || !strings.HasPrefix(resp.Header.Get("Location"), "/groups?done=") {
		t.Fatalf("a good value: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if v, _ := patchstate.Retention(p.ctx, p.f.DB); v != 365*86400 {
		t.Fatalf("option %d, want 365 days", v)
	}
	var data string
	p.f.DB.QueryRow("SELECT data FROM audit_log WHERE action = 'option.set' AND actor LIKE 'user:%' AND object_ref = 'patch_retention_s'").Scan(&data)
	if !strings.Contains(data, `"old": 15552000`) && !strings.Contains(data, `"old":15552000`) {
		t.Errorf("audit data %q", data)
	}
	if _, body = admin.get("/groups"); !strings.Contains(body, `id="patch-retention-days" type="number" name="days" value="365"`) {
		t.Error("the new value isn't shown")
	}
	// The other two options are untouched.
	if v, _ := patchstate.Option(p.ctx, p.f.DB); v != patchstate.DefaultScanMaxAge {
		t.Errorf("scan age changed: %d", v)
	}
	if v, _ := software.Retention(p.ctx, p.f.DB); v != software.DefaultRetention {
		t.Errorf("software retention changed: %d", v)
	}
	for _, d := range []string{"30", "3650"} {
		if resp, _ := admin.post("/options/patch-retention", form(d), nil, false); resp.StatusCode != 303 {
			t.Errorf("days %s: %d", d, resp.StatusCode)
		}
	}
}

// The two actions lead to the New job form with the devices ticked and, when exactly one active task fits, that task.
func TestJobNewFromUpdates(t *testing.T) {
	p := newPatchWorld(t)
	win2, _ := p.f.AddDevice(t, "WS2025-HOST", "windows")
	b := p.signedIn(p.user("olle", "both", "admin"))
	tick := func(body, id string) bool { return strings.Contains(body, `name="device" value="`+id+`" checked`) }
	_, body := b.get("/jobs/new?device=" + p.win + "&device=" + win2 + "&do=scan")
	scanDigest := p.f.Tasks["lab.patch.wua.scan"]
	if !tick(body, p.win) || !tick(body, win2) || tick(body, p.lin) {
		t.Error("the chosen devices aren't ticked")
	}
	if !strings.Contains(body, `<option value="`+scanDigest+`" selected`) || !strings.Contains(body, "Chosen for you: wua.scan") {
		t.Error("the Windows scan task isn't preselected")
	}
	_, body = b.get("/jobs/new?device=" + p.win + "&device=" + win2 + "&do=install")
	if !strings.Contains(body, `<option value="`+p.f.Tasks["lab.patch.wua.install"]+`" selected`) || !strings.Contains(body, ">all_security=true</textarea>") {
		t.Error("the Windows install task isn't preselected with its security parameter")
	}
	_, body = b.get("/jobs/new?device=" + p.lin + "&do=install")
	if !strings.Contains(body, `<option value="`+p.f.Tasks["lab.patch.pkg.upgrade"]+`" selected`) || !strings.Contains(body, ">scope=security</textarea>") {
		t.Error("the Linux install task isn't preselected with its scope")
	}
	_, body = b.get("/jobs/new?device=" + p.lin + "&do=scan")
	if !strings.Contains(body, `<option value="`+p.f.Tasks["lab.patch.pkg.list"]+`" selected`) {
		t.Error("the Linux scan task isn't preselected")
	}
	// Windows and Linux together: no task is chosen, and the form says why. No devices or no do: nothing is preset.
	_, body = b.get("/jobs/new?device=" + p.win + "&device=" + p.lin + "&do=scan")
	if strings.Contains(body, " selected data-name") || !strings.Contains(body, "choose the devices of one kind") {
		t.Error("a mixed selection must not choose a task")
	}
	_, body = b.get("/jobs/new?device=" + p.win)
	if !tick(body, p.win) || strings.Contains(body, "Chosen for you") {
		t.Error("one device without do")
	}
	// Two active tasks with the same action: ask instead of guessing.
	_, body = b.get("/jobs/new?device=" + p.win + "&do=install")
	if strings.Contains(body, "choose a task") {
		t.Error("a single match was reported as ambiguous")
	}
}

// classRow is a Windows scan row with the classification the client reports.
func classRow(i int, title, class string) map[string]any {
	r := wuaRow(i, title, "Important")
	if class != "" { // the member is optional; "" isn't a value of its enum
		r["classification"] = class
	}
	r["categories"] = []any{"Windows 11", "Some Classification"}
	return r
}

// The by-update view has a Classification column and a ?cls= filter that combines with the text filter and is carried
// by the chips; the device tab shows the classification and the other categories under the title, escaped.
func TestUpdatesClassification(t *testing.T) {
	p := newPatchWorld(t)
	p.postResult("lab.patch.wua.scan", p.win, p.winKey, "finished", time.Now().Unix()-600, wuaScanResult(false, nil,
		classRow(1, "Monthly security fix", "security"), classRow(2, "Fix for a bug", "critical"),
		classRow(3, `<script>alert("x")</script> definitions`, "definition"), classRow(4, "Mystery update", "")))
	p.postResult("lab.patch.pkg.list", p.lin, p.f.ExecutorPriv, "finished", time.Now().Unix()-600, pkgListResult(false, pkgRow("openssl", true)))
	b := p.signedIn(p.user("olle", "both", "admin"))
	_, body := b.get("/updates?view=update")
	for _, want := range []string{"<th>Classification</th>", "Security Updates", "Critical Updates", "Definition Updates", "openssl",
		"Critical security updates", `<option value="" selected>All classifications</option>`, `<option value="definition">Definition Updates</option>`,
		"&lt;script&gt;alert(&#34;x&#34;)&lt;/script&gt; definitions"} {
		if !strings.Contains(body, want) {
			t.Errorf("by update lacks %q", want)
		}
	}
	if strings.Contains(body, "<script>alert") {
		t.Error("an update title isn't escaped")
	}
	// The filter keeps the matching Windows updates and hides the packages.
	_, body = b.get("/updates?view=update&cls=critical")
	if !strings.Contains(body, "Fix for a bug") || strings.Contains(body, "Monthly security fix") || strings.Contains(body, "openssl") ||
		!strings.Contains(body, `<option value="critical" selected>`) {
		t.Errorf("the classification filter:\n%s", body)
	}
	// An unknown value is no filter.
	_, body = b.get("/updates?view=update&cls=nonsense")
	if !strings.Contains(body, "Fix for a bug") || !strings.Contains(body, "openssl") || strings.Contains(body, "nonsense") {
		t.Error("an unknown classification value filters or is echoed")
	}
	// It combines with the text filter and is carried by the chips.
	_, body = b.get("/updates?view=update&cls=security&q=Monthly")
	if !strings.Contains(body, "Monthly security fix") || strings.Contains(body, "Fix for a bug") {
		t.Error("the classification and text filters don't combine")
	}
	_, body = b.get("/updates?view=update&cls=security&q=nothing-like-this")
	if strings.Contains(body, "Monthly security fix") {
		t.Error("the text filter is ignored next to the classification")
	}
	_, body = b.get("/updates?view=update&cls=security")
	if !strings.Contains(body, "cls=security") {
		t.Error("the chips don't carry the classification")
	}
	// The device tab: a Classification column, the other categories under the title.
	_, body = b.get("/devices/" + p.win + "?tab=updates")
	for _, want := range []string{"<th>Classification</th>", "Security Updates", "Critical Updates", "Windows 11, Some Classification", "non-security"} {
		if !strings.Contains(body, want) {
			t.Errorf("device tab lacks %q", want)
		}
	}
	if strings.Contains(body, "<th>Category</th>") || strings.Contains(body, "<script>alert") {
		t.Error("the old Category column or an unescaped title")
	}
}
