// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui_test

import (
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

const (
	hostileName = `<script>alert(1)</script>"'`
	hostilePub  = `<img src=x onerror=alert(2)>`
)

func withSections(inv map[string]any, extra map[string]any) map[string]any {
	for k, v := range extra {
		inv[k] = v
	}
	return inv
}

func pkgSection(truncated bool, list ...[3]string) map[string]any {
	items := []any{}
	for _, p := range list {
		items = append(items, map[string]any{"name": p[0], "arch": "amd64", "version": p[2]})
	}
	return map[string]any{"packages": items, "packages_truncated": truncated}
}

// seedSoftware: the Linux device has a baseline list and, after a pkg.upgrade, an upgraded openssl and a new package;
// the Windows device has programs with a hostile name and publisher.
func (p *patchWorld) seedSoftware() {
	now := time.Now().Unix()
	p.postInventory(p.lin, p.f.ExecutorPriv, 1, now-9*86400, withSections(linInventory("ubuntu", "24.04", "6.8.0-40-generic", false),
		pkgSection(false, [3]string{"openssl", "", "3.0.13-1"}, [3]string{"vim", "", "9.1"})))
	p.postResult("lab.patch.pkg.upgrade", p.lin, p.f.ExecutorPriv, "finished", now-3600, pkgUpgradeResult())
	p.postInventory(p.lin, p.f.ExecutorPriv, 2, now-1800, withSections(linInventory("ubuntu", "24.04", "6.8.0-40-generic", false),
		pkgSection(false, [3]string{"openssl", "", "3.0.13-2"}, [3]string{"vim", "", "9.1"}, [3]string{"curl", "", "8.5"})))
	p.postInventory(p.win, p.winKey, 1, now-300, withSections(winInventory(2000, false), map[string]any{
		"programs": []any{map[string]any{"name": hostileName, "version": "2.0", "publisher": hostilePub, "source": "hklm"},
			map[string]any{"name": "7-Zip", "version": "24.08", "publisher": "Igor Pavlov", "source": "hklm_wow6432"}},
		"programs_truncated": true}))
}

func TestSoftwarePages(t *testing.T) {
	p := newPatchWorld(t)
	p.seedSoftware()
	b := p.signedIn(p.user("olle", "both", "admin"))

	resp, body := b.get("/software")
	if resp.StatusCode != 200 {
		t.Fatalf("/software: %d\n%s", resp.StatusCode, body)
	}
	for _, want := range []string{"openssl", "3.0.13-2", "7-Zip", "Igor Pavlov", "Linux packages", "Windows programs", "Changes in the last 7 days",
		"Upgraded", "3.0.13-1 → 3.0.13-2", "likely by", "a package upgrade job", `href="/software"`, "cut by the client",
		"&lt;script&gt;alert(1)&lt;/script&gt;"} {
		if !strings.Contains(body, want) {
			t.Errorf("/software lacks %q", want)
		}
	}
	// Hostile device text is escaped everywhere, never markup.
	if strings.Contains(body, "<script>alert") || strings.Contains(body, "<img src=x") {
		t.Errorf("/software has unescaped device text")
	}
	if !regexp.MustCompile(`href="/software/title\?kind=pkg&amp;name=openssl"`).MatchString(body) {
		t.Errorf("no title link for openssl")
	}
	// Filters.
	_, body = b.get("/software?kind=program")
	if !strings.Contains(body, "7-Zip") || strings.Contains(body, `>curl<`) {
		t.Errorf("kind=program filter")
	}
	_, body = b.get("/software?q=OPENSSL")
	if !strings.Contains(body, "openssl") || strings.Contains(body, "7-Zip") {
		t.Errorf("search filter")
	}
	_, body = b.get("/software?q=nothing-like-this")
	if !strings.Contains(body, "No software matches.") {
		t.Errorf("empty search")
	}

	// A title page: devices with it, its history, the link to the job.
	resp, body = b.get("/software/title?kind=pkg&name=openssl")
	if resp.StatusCode != 200 {
		t.Fatalf("title: %d", resp.StatusCode)
	}
	for _, want := range []string{"ubuntu-host", "3.0.13-2", "Upgraded", `href="/devices/` + p.lin + `?tab=software"`, `href="/jobs/`} {
		if !strings.Contains(body, want) {
			t.Errorf("title lacks %q", want)
		}
	}
	_, body = b.get("/software/title?" + url.Values{"kind": {"program"}, "name": {hostileName}}.Encode())
	if !strings.Contains(body, "&lt;img src=x onerror=alert(2)&gt;") || strings.Contains(body, "<img src=x") || strings.Contains(body, "<script>alert") {
		t.Errorf("hostile title page not escaped")
	}
	if resp, _ := b.get("/software/title?kind=pkg&name=no-such"); resp.StatusCode != 404 {
		t.Errorf("unknown title: %d", resp.StatusCode)
	}
	if resp, _ := b.get("/software/title?kind=zzz&name=x"); resp.StatusCode != 404 {
		t.Errorf("bad kind: %d", resp.StatusCode)
	}

	// The device tab, with the baseline wording and the history.
	resp, body = b.get("/devices/" + p.lin + "?tab=software")
	if resp.StatusCode != 200 {
		t.Fatalf("device tab: %d", resp.StatusCode)
	}
	for _, want := range []string{"Installed software", "Already there when MMP first listed it", "curl", "Installed", "Upgraded", "likely by", `aria-current="page">Software</a>`} {
		if !strings.Contains(body, want) {
			t.Errorf("device tab lacks %q", want)
		}
	}
	if strings.Contains(body, "<script>alert") {
		t.Errorf("device tab has unescaped text")
	}
	_, body = b.get("/devices/" + p.win + "?tab=software")
	if !strings.Contains(body, "The client cut the list") || !strings.Contains(body, "&lt;img src=x onerror=alert(2)&gt;") || strings.Contains(body, "<img src=x") {
		t.Errorf("truncated list note or escaping on the Windows tab")
	}
	_, body = b.get("/devices/" + p.lin)
	if !strings.Contains(body, "?tab=software") {
		t.Errorf("no Software tab link on the summary")
	}
}

func TestSoftwareEmptyAndPermissions(t *testing.T) {
	p := newPatchWorld(t)
	p.seed() // inventories without software lists: an older client
	b := p.signedIn(p.user("olle", "both", "admin"))
	_, body := b.get("/software")
	if !strings.Contains(body, "No device has sent a software list yet") || !strings.Contains(body, "0.15.0-alpha.12") {
		t.Errorf("empty state missing:\n%s", body)
	}
	_, body = b.get("/devices/" + p.lin + "?tab=software")
	if !strings.Contains(body, "hasn't sent a software list") || !strings.Contains(body, "0.15.0-alpha.12") {
		t.Errorf("device empty state missing")
	}
	if !strings.Contains(body, `href="/software"`) {
		t.Errorf("no sidebar link for a user with run")
	}
	nobody := p.signedIn(p.user("ann", "login"))
	for _, path := range []string{"/software", "/software/title?kind=pkg&name=x", "/devices/" + p.lin + "?tab=software"} {
		if resp, _ := nobody.get(path); resp.StatusCode != 403 {
			t.Errorf("no roles %s: %d", path, resp.StatusCode)
		}
	}
	_, body = nobody.get("/")
	if strings.Contains(body, `href="/software"`) {
		t.Errorf("the Software link shows for a user without run")
	}
	op := p.signedIn(p.user("carol", "login", "operator"))
	if resp, _ := op.get("/software"); resp.StatusCode != 200 {
		t.Errorf("operator: %d", resp.StatusCode)
	}
}

// swPkgs and swProgs make the packages and programs sections from name, version (and publisher) pairs.
func swPkgs(nv ...string) map[string]any {
	var items []any
	for i := 0; i+1 < len(nv); i += 2 {
		items = append(items, map[string]any{"name": nv[i], "arch": "amd64", "version": nv[i+1]})
	}
	return map[string]any{"packages": items, "packages_truncated": false}
}

func swProgs(nvp ...string) map[string]any {
	var items []any
	for i := 0; i+2 < len(nvp); i += 3 {
		items = append(items, map[string]any{"name": nvp[i], "version": nvp[i+1], "publisher": nvp[i+2], "source": "hklm"})
	}
	return map[string]any{"programs": items, "programs_truncated": false}
}
