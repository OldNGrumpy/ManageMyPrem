// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui_test

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"mmp/server/internal/patchstate"
)

var tileRe = regexp.MustCompile(`<a class="tile" href="([^"]+)"><div class="tn"><span class="num">([^<]+)</span>.*?<div class="strong">([^<]+)</div>`)

// tiles reads the Overview's tiles as label -> number and href.
func tiles(body string) map[string][2]string {
	out := map[string][2]string{}
	for _, m := range tileRe.FindAllStringSubmatch(body, -1) {
		out[m[3]] = [2]string{m[2], m[1]}
	}
	return out
}

// The Overview's patch status: tiles that link to the matching Updates filter, the 14-day chart, the devices that need
// attention (worst first, linked to their Updates tab) and the most widespread missing security updates.
func TestOverviewPatch(t *testing.T) {
	p := newPatchWorld(t)
	p.seed()
	b := p.signedIn(p.user("olle", "both", "admin"))
	resp, body := b.get("/")
	if resp.StatusCode != 200 {
		t.Fatalf("/: %d", resp.StatusCode)
	}
	if !strings.Contains(body, "Patch status") || !strings.Contains(body, "· 2 active devices") {
		t.Error("no patch status heading with the device count")
	}
	tl := tiles(body)
	for label, want := range map[string][2]string{"Fully patched": {"0 of 2", "/updates?f=uptodate"}, "Missing security updates": {"1", "/updates?f=security"},
		"Restart pending": {"1", "/updates?f=restart"}, "Scan too old": {"0", "/updates?f=old"}, "Security status unknown": {"1", "/updates?f=unknown"}} {
		if tl[label] != want {
			t.Errorf("tile %q = %v, want %v", label, tl[label], want)
		}
	}
	for _, want := range []string{"1 of them missing critical security", "(configurable)", "No scan for more than 3 days",
		`<svg class="chart"`, "Devices missing security updates, last 14 days", `class="seg-crit"`, "1 of them critical security",
		"Needs attention", `href="/devices/` + p.win + `?tab=updates">WIN11-HOST</a>`, `href="/devices/` + p.lin + `?tab=updates">ubuntu-host</a>`,
		"214 missing · 9 critical", "last scan <time", "Most widespread missing updates", "Cumulative update for the OS", `href="/updates?q=KB5000001&amp;view=update"`,
		`href="/updates">All devices and updates</a>`, "Waiting for someone", "pending approvals", "Open alerts"} {
		if !strings.Contains(body, want) {
			t.Errorf("/ lacks %q", want)
		}
	}
	// The Windows device misses critical updates and comes first.
	if i, j := strings.Index(body, "WIN11-HOST</a>"), strings.Index(body, "ubuntu-host</a>"); i < 0 || j < 0 || i > j {
		t.Error("the device that misses critical updates isn't listed first")
	}
	// A scan that is too old: the device leaves the security tile, its updates leave the widespread table.
	p.admin().Exec("UPDATE device_scan SET scanned_at = ? WHERE device_id = ?", p.now.Unix()-5*86400-60, p.win)
	_, body = b.get("/")
	tl = tiles(body)
	if tl["Scan too old"][0] != "1" || tl["Missing security updates"][0] != "0" || strings.Contains(body, "Cumulative update for the OS") ||
		!strings.Contains(body, "No security update is missing") {
		t.Errorf("too old: tiles %v", tl)
	}
	if i, j := strings.Index(body, "WIN11-HOST</a>"), strings.Index(body, "ubuntu-host</a>"); i < 0 || j < 0 || i > j {
		t.Error("a device with a scan that is too old isn't listed before the one with an unknown security status")
	}
	// Without the run permission there is no patch status (the Updates page needs it).
	nobody := p.signedIn(p.user("ann", "login"))
	if _, body = nobody.get("/"); strings.Contains(body, "Patch status") || strings.Contains(body, `class="tile"`) {
		t.Error("the Overview shows the patch status to a user without run")
	}
}

// Nothing to draw yet: no active device, or devices without a scan.
func TestOverviewPatchEmpty(t *testing.T) {
	p := newPatchWorld(t)
	b := p.signedIn(p.user("olle", "both", "admin"))
	_, body := b.get("/")
	for _, want := range []string{"never been scanned", "nothing to chart yet", "No security update is missing"} {
		if !strings.Contains(body, want) {
			t.Errorf("no-scan Overview lacks %q", want)
		}
	}
	if strings.Contains(body, `<svg class="chart"`) {
		t.Error("a chart without any scan")
	}
	if tl := tiles(body); tl["Fully patched"][0] != "0 of 2" {
		t.Errorf("tiles %v", tl)
	}
	p.admin().Exec("UPDATE devices SET state = 'retired'")
	_, body = b.get("/")
	if !strings.Contains(body, "No device is active yet") || strings.Contains(body, `class="tile"`) || strings.Contains(body, `<svg class="chart"`) {
		t.Error("the zero-device Overview")
	}
}

// At most eight rows need attention; the rest is a count.
func TestOverviewAttentionLimit(t *testing.T) {
	p := newPatchWorld(t)
	for i := range 8 {
		p.f.AddDevice(t, fmt.Sprintf("extra-%d", i), "windows")
	}
	b := p.signedIn(p.user("olle", "both", "admin"))
	_, body := b.get("/")
	if n := strings.Count(body, `?tab=updates">`); n != 8 {
		t.Errorf("%d rows in Needs attention, want 8", n)
	}
	if !strings.Contains(body, "2 more not shown.") {
		t.Error("the rest isn't counted")
	}
}

// Host names and update titles come from devices: the Overview and the Alerts page show them escaped.
func TestOverviewEscapingAndAlerts(t *testing.T) {
	p := newPatchWorld(t)
	p.seed()
	const evil = `<script>alert("x")</script>`
	const img = `<img src=x onerror=alert(1)>`
	db := p.admin()
	db.Exec("UPDATE devices SET hostname_reported = ? WHERE device_id = ?", img, p.win)
	db.Exec("UPDATE devices SET hostname_reported = ? WHERE device_id = ?", evil, p.lin)
	db.Exec("UPDATE device_missing SET title = ?, kb = ? WHERE device_id = ? AND ord = 0", evil, `KB<b>1</b>`, p.win)
	db.Exec("UPDATE device_missing SET name = ?, security = 1 WHERE device_id = ? AND ord = 0", img, p.lin)
	b := p.signedIn(p.user("olle", "both", "admin"))
	a := &patchstate.Alerter{DB: p.f.DB, Now: time.Now}
	if r, _, err := a.Tick(p.ctx); err != nil || r != 1 {
		t.Fatalf("alerts: %d %v", r, err)
	}
	for _, path := range []string{"/", "/alerts"} {
		resp, body := b.get(path)
		if resp.StatusCode != 200 {
			t.Fatalf("%s: %d", path, resp.StatusCode)
		}
		for _, raw := range []string{`<script>alert("x")`, `<img src=x`, `<b>`} {
			if strings.Contains(body, raw) {
				t.Errorf("%s: unescaped %q", path, raw)
			}
		}
		if eventAttr.MatchString(body) || styleAttr.MatchString(body) {
			t.Errorf("%s: an event handler or style attribute", path)
		}
		if !strings.Contains(body, "&lt;img src=x onerror=alert(1)&gt;") {
			t.Errorf("%s: the escaped host name is missing", path)
		}
	}
	_, body := b.get("/")
	for _, want := range []string{"&lt;script&gt;alert(&#34;x&#34;)&lt;/script&gt;", "KB&lt;b&gt;1&lt;/b&gt;"} {
		if !strings.Contains(body, want) {
			t.Errorf("Overview lacks the escaped %q", want)
		}
	}
	// The alert on the Alerts page: its kind in words, severity, the sentence, no internal reference.
	_, body = b.get("/alerts")
	for _, want := range []string{"Missing critical security", `title="critical"`, "9 critical security and 200 security updates missing (214 in all)", "last scan 20", `href="/devices/` + p.win + `"`} {
		if !strings.Contains(body, want) {
			t.Errorf("Alerts page lacks %q", want)
		}
	}
	if strings.Contains(body, "device:"+p.win) {
		t.Error("the Alerts page shows the internal object reference")
	}
}
