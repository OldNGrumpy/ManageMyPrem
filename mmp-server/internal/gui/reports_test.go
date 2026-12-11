// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui_test

import (
	"encoding/csv"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"mmp/server/internal/patchstate"
)

// seedScans is seed's two scan results without its inventories, for tests that start from seedSoftware (which sends the
// inventories): the Windows device misses 9 critical and 200 security updates, the Linux device can't tell.
func (p *patchWorld) seedScans() {
	now := p.now.Unix()
	var rows []map[string]any
	for i := range 100 {
		rows = append(rows, wuaRow(i+1, fmt.Sprintf("Cumulative update %d", i+1), "Important"))
	}
	rows[0] = wuaRow(1, "Cumulative update for the OS", "Critical")
	p.postResult("lab.patch.wua.scan", p.win, p.winKey, "finished", now-600, wuaScanResult(true,
		map[string]any{"critical": 9, "important": 150, "moderate": 40, "low": 10, "unrated": 5}, rows...))
	p.postResult("lab.patch.pkg.list", p.lin, p.f.ExecutorPriv, "finished", now-600, pkgListResult(false, pkgRow("openssl", true), pkgRow("vim", false)))
}

const evilHost = `=HYPERLINK("http://x.example","a"),b`

// csvOf reads a CSV response: the status, the BOM, the headers, the records (the header row first).
func csvOf(t *testing.T, resp *http.Response, body string) [][]string {
	t.Helper()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d: %.200s", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/csv; charset=utf-8" {
		t.Errorf("content type %q", ct)
	}
	if !strings.HasPrefix(body, "\xEF\xBB\xBF") {
		t.Errorf("no byte order mark: %.20q", body)
	}
	if !strings.Contains(body, "\r\n") || strings.Contains(strings.ReplaceAll(body, "\r\n", ""), "\n") && !strings.Contains(body, "\"") {
		t.Errorf("not CRLF")
	}
	recs, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(body, "\xEF\xBB\xBF"))).ReadAll()
	if err != nil {
		t.Fatalf("not valid CSV: %v\n%.300s", err, body)
	}
	return recs
}

func col(t *testing.T, recs [][]string, name string) int {
	t.Helper()
	for i, h := range recs[0] {
		if h == name {
			return i
		}
	}
	t.Fatalf("no column %q in %v", name, recs[0])
	return -1
}

func rowOf(t *testing.T, recs [][]string, c int, val string) []string {
	t.Helper()
	for _, r := range recs[1:] {
		if r[c] == val {
			return r
		}
	}
	t.Fatalf("no row with %q in column %d", val, c)
	return nil
}

func TestCSVExports(t *testing.T) {
	p := newPatchWorld(t)
	p.seedSoftware()
	p.seedScans()
	b := p.signedIn(p.user("olle", "both", "admin"))
	date := p.now.UTC().Format("20060102")
	disp := func(resp *http.Response, what string) {
		t.Helper()
		if got, want := resp.Header.Get("Content-Disposition"), "attachment; filename=mmp-"+what+"-"+date+".csv"; got != want {
			t.Errorf("Content-Disposition %q, want %q", got, want)
		}
	}

	// Packages: the repositories of the Linux device now say which are security updates.
	p.admin().Exec("UPDATE device_missing SET security = (name = 'openssl') WHERE device_id = ? AND name IN ('openssl', 'vim')", p.lin)

	// Updates by device.
	resp, body := b.get("/updates.csv")
	recs := csvOf(t, resp, body)
	disp(resp, "updates-by-device")
	if got := strings.Join(recs[0], ","); got != "host,OS,status,critical security,security,non-security,total,exact,last scan UTC,restart pending,device id" {
		t.Errorf("columns %s", got)
	}
	if len(recs) != 3 {
		t.Fatalf("%d records", len(recs))
	}
	win := rowOf(t, recs, 0, "WIN11-HOST")
	want := []string{"WIN11-HOST", "Windows 11 Pro 24H2", "Missing critical security", "9", "200", "5", "214", "yes", "", "no", p.win}
	for i, w := range want {
		if i == 8 {
			if _, err := time.Parse(time.RFC3339, win[i]); err != nil || !strings.HasSuffix(win[i], "Z") {
				t.Errorf("last scan %q is not UTC ISO 8601", win[i])
			}
			continue
		}
		if win[i] != w {
			t.Errorf("WIN11-HOST column %s = %q, want %q", recs[0][i], win[i], w)
		}
	}
	lin := rowOf(t, recs, 0, "ubuntu-host")
	if lin[3] != "" || lin[4] != "unknown" || lin[5] != "2" || lin[9] != "no" {
		t.Errorf("ubuntu-host %v", lin)
	}
	// The filters of the page are the filters of the file.
	_, body = b.get("/updates.csv?f=critical")
	if recs = csvOf(t, &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/csv; charset=utf-8"}}}, body); len(recs) != 2 || recs[1][0] != "WIN11-HOST" {
		t.Errorf("critical filter: %v", recs)
	}
	_, body = b.get("/updates.csv?q=KB5000042")
	if !strings.Contains(body, "WIN11-HOST") || strings.Contains(body, "ubuntu-host") {
		t.Error("text filter")
	}
	_, body = b.get("/updates.csv?q=nothing-matches")
	if n := strings.Count(body, "\r\n"); n != 1 {
		t.Errorf("an empty result is the header row only, got %d lines", n)
	}

	// Updates by update: every update, not the 500-row page cut or the five hosts of a page row.
	resp, body = b.get("/updates.csv?view=update")
	recs = csvOf(t, resp, body)
	disp(resp, "updates-by-update")
	if got := strings.Join(recs[0], ","); got != "kind,kb or package,update id,title,classification,severity,severity group,needs restart,devices,hosts" {
		t.Errorf("columns %s", got)
	}
	if len(recs) != 1+100+2 {
		t.Errorf("%d update rows, want 102", len(recs)-1)
	}
	cu := rowOf(t, recs, col(t, recs, "kb or package"), "KB5000001")
	if cu[0] != "Windows" || cu[3] != "Cumulative update for the OS" || cu[5] != "Critical" || cu[6] != "critical security" || cu[7] != "maybe" || cu[8] != "1" || cu[9] != "WIN11-HOST" {
		t.Errorf("KB5000001: %v", cu)
	}
	ssl := rowOf(t, recs, 1, "openssl")
	if ssl[0] != "apt" || ssl[3] != "openssl → 1.0-2" || ssl[6] != "security" || ssl[9] != "ubuntu-host" {
		t.Errorf("openssl: %v", ssl)
	}
	if vim := rowOf(t, recs, 1, "vim"); vim[6] != "non-security" {
		t.Errorf("vim: %v", vim)
	}
	_, body = b.get("/updates.csv?view=update&f=critical")
	if !strings.Contains(body, "KB5000001") || strings.Contains(body, "openssl") {
		t.Error("the critical filter of the update export")
	}
	// A device that misses an update is in its host list, as many as there are.
	for i := range 6 {
		id, key := p.f.AddDevice(t, fmt.Sprintf("many-%d", i), "windows")
		p.admin().Exec("UPDATE devices SET hostname_reported = ? WHERE device_id = ?", fmt.Sprintf("many-%d", i), id)
		p.postResult("lab.patch.wua.scan", id, key, "finished", p.now.Unix()-60, wuaScanResult(false, map[string]any{"critical": 1, "important": 0, "moderate": 0, "low": 0, "unrated": 0},
			wuaRow(1, "Cumulative update for the OS", "Critical")))
	}
	_, body = b.get("/updates.csv?view=update&q=KB5000001")
	recs = csvOf(t, &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/csv; charset=utf-8"}}}, body)
	if len(recs) != 2 || recs[1][8] != "7" || len(strings.Split(recs[1][9], "; ")) != 7 {
		t.Errorf("seven devices miss KB5000001: %v", recs)
	}

	// A device's missing updates.
	resp, body = b.get("/devices/" + p.win + "/updates.csv")
	recs = csvOf(t, resp, body)
	disp(resp, "updates-WIN11-HOST")
	if got := strings.Join(recs[0], ","); got != "host,kind,kb or package,update id,title,severity,classification,size bytes,needs restart,installed version,available version,security" {
		t.Errorf("columns %s", got)
	}
	if len(recs) != 101 || recs[1][0] != "WIN11-HOST" || recs[1][1] != "Windows" || recs[1][7] != "52428800" {
		t.Errorf("device updates: %d rows, first %v", len(recs), recs[1])
	}
	_, body = b.get("/devices/" + p.lin + "/updates.csv")
	recs = csvOf(t, &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/csv; charset=utf-8"}}}, body)
	if r := rowOf(t, recs, 2, "openssl"); r[1] != "package" || r[9] != "1.0-1" || r[10] != "1.0-2" || r[11] != "yes" {
		t.Errorf("package row %v", r)
	}

	// Software titles.
	resp, body = b.get("/software.csv")
	recs = csvOf(t, resp, body)
	disp(resp, "software")
	if got := strings.Join(recs[0], ","); got != "kind,name,publisher,devices,versions,first seen UTC" {
		t.Errorf("columns %s", got)
	}
	if r := rowOf(t, recs, 1, "openssl"); r[0] != "Linux package" || r[3] != "1" || r[4] != "3.0.13-2:1" {
		t.Errorf("openssl title %v", r)
	}
	if r := rowOf(t, recs, 1, "7-Zip"); r[0] != "Windows program" || r[2] != "Igor Pavlov" {
		t.Errorf("7-Zip title %v", r)
	}
	_, body = b.get("/software.csv?kind=program")
	if !strings.Contains(body, "7-Zip") || strings.Contains(body, "openssl") {
		t.Error("kind filter")
	}
	_, body = b.get("/software.csv?q=OPENSSL")
	if !strings.Contains(body, "openssl") || strings.Contains(body, "7-Zip") {
		t.Error("search filter")
	}

	// Software on a device, and software changes.
	resp, body = b.get("/devices/" + p.lin + "/software.csv")
	recs = csvOf(t, resp, body)
	disp(resp, "software-ubuntu-host")
	if got := strings.Join(recs[0], ","); got != "host,kind,name,publisher,arch,version,installed UTC,first seen UTC,there before MMP listed it,install date reported" {
		t.Errorf("columns %s", got)
	}
	if r := rowOf(t, recs, 2, "curl"); r[0] != "ubuntu-host" || r[4] != "amd64" || r[5] != "8.5" || r[8] != "no" {
		t.Errorf("curl %v", r)
	}
	if r := rowOf(t, recs, 2, "vim"); r[8] != "yes" {
		t.Errorf("vim is from the baseline: %v", r)
	}
	resp, body = b.get("/software/changes.csv")
	recs = csvOf(t, resp, body)
	disp(resp, "software-changes")
	if got := strings.Join(recs[0], ","); got != "host,kind,name,arch,change,from,to,seen UTC,likely job,likely job action" {
		t.Errorf("columns %s", got)
	}
	up := rowOf(t, recs, 2, "openssl")
	if up[0] != "ubuntu-host" || up[4] != "upgraded" || up[5] != "3.0.13-1" || up[6] != "3.0.13-2" || up[8] == "" || up[9] != "pkg.upgrade" {
		t.Errorf("openssl change %v", up)
	}
	if r := rowOf(t, recs, 2, "curl"); r[4] != "installed" || r[5] != "" || r[6] != "8.5" {
		t.Errorf("curl change %v", r)
	}
	// since: a date, Unix seconds, a bad value; the changes of one device.
	_, body = b.get(fmt.Sprintf("/software/changes.csv?since=%d", p.now.Unix()-600))
	if strings.Contains(body, "openssl") {
		t.Errorf("since in Unix seconds: %.300s", body)
	}
	_, body = b.get("/software/changes.csv?since=" + p.now.UTC().AddDate(0, 0, -30).Format(time.DateOnly))
	if !strings.Contains(body, "openssl") {
		t.Error("since as a date")
	}
	if resp, _ := b.get("/software/changes.csv?since=yesterday"); resp.StatusCode != 400 {
		t.Errorf("a bad since: %d", resp.StatusCode)
	}
	resp, body = b.get("/devices/" + p.lin + "/software/changes.csv?since=" + p.now.UTC().AddDate(0, 0, -30).Format(time.DateOnly))
	recs = csvOf(t, resp, body)
	disp(resp, "software-changes-ubuntu-host")
	for _, r := range recs[1:] {
		if r[0] != "ubuntu-host" {
			t.Errorf("a change of another device: %v", r)
		}
	}
	_, body = b.get("/software/changes.csv?since=2020-01-01&kind=program")
	if strings.Contains(body, "openssl") {
		t.Error("kind filter of the changes")
	}

	// Unknown devices.
	for _, path := range []string{"/devices/nope/updates.csv", "/devices/nope/software.csv", "/devices/nope/software/changes.csv"} {
		if resp, _ := b.get(path); resp.StatusCode != 404 {
			t.Errorf("%s: %d", path, resp.StatusCode)
		}
	}
	// Reading isn't audited, as for the pages: not one export writes an audit row.
	var auditBefore, auditAfter int
	p.f.DB.QueryRow("SELECT COUNT(*) FROM audit_log").Scan(&auditBefore)
	for _, path := range []string{"/updates.csv", "/updates.csv?view=update", "/devices/" + p.win + "/updates.csv", "/software.csv", "/software/changes.csv",
		"/devices/" + p.lin + "/software.csv", "/devices/" + p.lin + "/software/changes.csv", "/reports/patch"} {
		b.get(path)
	}
	p.f.DB.QueryRow("SELECT COUNT(*) FROM audit_log").Scan(&auditAfter)
	if auditAfter != auditBefore {
		t.Errorf("exports wrote %d audit rows", auditAfter-auditBefore)
	}
}

// Names, titles and versions come from devices: a cell that starts like a formula is made text; quoting is RFC 4180.
func TestCSVInjection(t *testing.T) {
	p := newPatchWorld(t)
	p.seedSoftware()
	p.seedScans()
	db := p.admin()
	db.Exec("UPDATE devices SET hostname_reported = ? WHERE device_id = ?", evilHost, p.win)
	db.Exec("UPDATE devices SET hostname_reported = ? WHERE device_id = ?", "+cmd|' /C calc'!A0", p.lin)
	db.Exec("UPDATE device_missing SET title = ?, kb = ? WHERE device_id = ? AND ord = 0", "@SUM(1+1)", "-1+1", p.win)
	db.Exec("UPDATE device_software SET name = ?, publisher = ?, version = ? WHERE name = '7-Zip'", "=1+1", "\t=2", "-3")
	db.Exec("UPDATE software_changes SET name = ? WHERE name = 'curl'", "@curl")
	b := p.signedIn(p.user("olle", "both", "admin"))
	for _, c := range []struct {
		path string
		want []string
	}{
		{"/updates.csv", []string{`"'=HYPERLINK(""http://x.example"",""a""),b"`, `'+cmd|' /C calc'!A0`}},
		{"/updates.csv?view=update", []string{`'@SUM(1+1)`, `'-1+1`, `"'=HYPERLINK(""http://x.example"",""a""),b"`}},
		{"/devices/" + p.win + "/updates.csv", []string{`'@SUM(1+1)`, `'-1+1`}},
		{"/software.csv", []string{`'=1+1`, "'\t=2", `'-3`}},
		{"/devices/" + p.win + "/software.csv", []string{`'=1+1`}},
		{"/software/changes.csv?since=2020-01-01", []string{`'@curl`}},
	} {
		resp, body := b.get(c.path)
		csvOf(t, resp, body)
		for _, w := range c.want {
			if !strings.Contains(body, w) {
				t.Errorf("%s lacks %q:\n%.600s", c.path, w, body)
			}
		}
		// No record starts a cell with a formula character, whatever the column.
		recs, _ := csv.NewReader(strings.NewReader(strings.TrimPrefix(body, "\xEF\xBB\xBF"))).ReadAll()
		for _, r := range recs {
			for _, cell := range r {
				if cell != "" && strings.ContainsRune("=+-@\t\r", rune(cell[0])) {
					t.Errorf("%s: a cell starts with %q", c.path, cell[:1])
				}
			}
		}
	}
	// The host name never reaches the file name unsanitised.
	resp, _ := b.get("/devices/" + p.win + "/updates.csv")
	if cd := resp.Header.Get("Content-Disposition"); !regexp.MustCompile(`^attachment; filename=mmp-updates-[A-Za-z0-9._-]+-\d{8}\.csv$`).MatchString(cd) {
		t.Errorf("Content-Disposition %q", cd)
	}
}

// Who may export: the permission of the page (run).
func TestCSVPermissions(t *testing.T) {
	p := newPatchWorld(t)
	p.seedSoftware()
	p.seedScans()
	op, nobody := p.signedIn(p.user("carol", "login", "operator")), p.signedIn(p.user("ann", "login"))
	for _, path := range []string{"/updates.csv", "/updates.csv?view=update", "/devices/" + p.win + "/updates.csv", "/software.csv", "/software/changes.csv",
		"/devices/" + p.lin + "/software.csv", "/devices/" + p.lin + "/software/changes.csv", "/reports/patch"} {
		if resp, _ := op.get(path); resp.StatusCode != 200 {
			t.Errorf("operator %s: %d", path, resp.StatusCode)
		}
		resp, body := nobody.get(path)
		if resp.StatusCode != 403 || strings.HasPrefix(body, "\xEF\xBB\xBF") || strings.Contains(body, "WIN11-HOST") {
			t.Errorf("no roles %s: %d", path, resp.StatusCode)
		}
		if resp.Header.Get("Content-Disposition") != "" {
			t.Errorf("no roles %s: a download header", path)
		}
	}
	// Signed out: to the sign-in page.
	if resp, _ := p.browser().get("/updates.csv"); resp.StatusCode != 303 {
		t.Errorf("signed out: %d", resp.StatusCode)
	}
}

// seedTrend gives the Windows device a week of daily counts, and the software a change on an earlier day.
func (p *patchWorld) seedTrend() {
	db := p.admin()
	today := p.now.UTC().Truncate(24 * time.Hour)
	for i := 1; i <= 8; i++ {
		d := today.AddDate(0, 0, -i)
		crit := 0
		if i%2 == 0 {
			crit = 2
		}
		db.Exec(`INSERT INTO patch_daily (day, device_id, kind, n_critical, n_security, n_other, n_total, exact, security_known, scanned_at) VALUES (?, ?, 'wua', ?, 4, 1, ?, 1, NULL, ?)`,
			d.Format(time.DateOnly), p.win, crit, crit+5, d.Unix()+43200)
	}
	db.Exec(`INSERT INTO software_changes (device_id, kind, name, arch, change_kind, from_version, to_version, seen_at, prev_seen_at, inventory_seq)
		VALUES (?, 'program', 'Contoso Agent', 'hklm', 'upgraded', '1.0', '1.1', ?, ?, 90), (?, 'program', 'Fabrikam', 'hklm', 'removed', '3.2', NULL, ?, ?, 91)`,
		p.win, today.Unix()-2*86400+3600, today.Unix()-3*86400, p.win, today.Unix()-2*86400+7200, today.Unix()-3*86400)
}

var (
	reportZoneRe = regexp.MustCompile(`Generated \d{4}-\d\d-\d\d \d\d:\d\d (CET|CEST) \(Europe/Stockholm\) · \d{4}-\d\d-\d\d \d\d:\d\d UTC · by <strong>olle</strong>`)
	svgRe        = regexp.MustCompile(`<svg class="chart" role="img" aria-labelledby="(tc-[a-z]+)-t tc-[a-z]+-d"`)
)

// The report page: the sections of the summary mail, the trend charts, the device table, the header, the period.
func TestPatchReport(t *testing.T) {
	p := newPatchWorld(t)
	p.seedSoftware()
	p.seedScans()
	p.seedTrend()
	p.g.TimeZone = "Europe/Stockholm"
	b := p.signedIn(p.user("olle", "both", "admin"))
	resp, body := b.get("/reports/patch")
	if resp.StatusCode != 200 {
		t.Fatalf("/reports/patch: %d\n%s", resp.StatusCode, body)
	}
	for _, want := range []string{"<h1>Patch report</h1>", "Devices <span", "· 2 active",
		"Fully patched", "0 of 2", "Missing security updates", "1 of them missing critical security", "Restart pending", "Scan too old", "over 3 days", "Security status unknown", "Never scanned",
		"Change over the period", "Devices missing security updates: 1 then, 1 now (no change).", "Of those, missing critical security:",
		"Needs attention", "2 of 2 devices, worst first", "Most widespread missing security updates", "Cumulative update for the OS", "1 of 2",
		"Open alerts: none", "Raised in the period: 0", "Installed software changes in the period", "upgraded", "installed", "removed", "3.0.13-1 → 3.0.13-2", "Contoso Agent",
		"All devices", "Last scan (UTC)", `id="print-report"`, `href="/updates.csv"`, `href="/updates.csv?view=update"`, `href="/software.csv"`, `href="/software/changes.csv?since=`,
		"Period: the last 7 days", "mmp.example.test", "by <strong>olle</strong>"} {
		if !strings.Contains(body, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	if !reportZoneRe.MatchString(body) {
		t.Errorf("the header lacks the generated time in the server zone and UTC")
	}
	// The sidebar entry.
	if !strings.Contains(body, `<a href="/reports/patch" class="on">Reports</a>`) {
		t.Error("no Reports entry in the sidebar, or not marked")
	}
	// Charts: the missing-updates chart and the software chart have bars, with a text alternative and a table.
	ids := map[string]bool{}
	for _, m := range svgRe.FindAllStringSubmatch(body, -1) {
		ids[m[1]] = true
	}
	if !ids["tc-missing"] || !ids["tc-patched"] || !ids["tc-software"] {
		t.Errorf("charts drawn: %v", ids)
	}
	for _, want := range []string{`<title id="tc-missing-t">Devices missing security updates, last 7 days</title>`, `<desc id="tc-missing-d">Bar chart, one bar per day from `,
		`class="seg-crit"`, `class="seg-sec"`, `class="seg-ok"`, `class="seg-upg"`, `class="seg-rem"`, `<details class="tech noprint"><summary>Show the numbers as a table</summary>`,
		"Missing critical security</th>", "scanned devices missing security updates"} {
		if !strings.Contains(body, want) {
			t.Errorf("charts lack %q", want)
		}
	}
	// Only what the CSP allows: no inline script, handler or style.
	if eventAttr.MatchString(body) || styleAttr.MatchString(body)  {
		t.Error("inline script, event handler or style in the report")
	}
	// The print layout is in the stylesheet, which the CSP lets the page load.
	resp, css := b.get("/static/mmp.css")
	for _, want := range []string{"@media print", "nav.side", "display: table-header-group", "break-before: page", "break-inside: avoid", "color: #000", "print-color-adjust: exact"} {
		if !strings.Contains(css, want) {
			t.Errorf("print stylesheet lacks %q", want)
		}
	}
	_, js := b.get("/static/mmp.js")
	if !strings.Contains(js, `getElementById("print-report")`) || !strings.Contains(js, "window.print()") {
		t.Error("mmp.js doesn't wire the Print button")
	}
	// /reports leads here.
	if resp, _ := b.get("/reports"); resp.StatusCode != 303 || resp.Header.Get("Location") != "/reports/patch" {
		t.Errorf("/reports: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	// The CSV file of the server's zone date.
	resp, _ = b.get("/updates.csv")
	zone, _ := time.LoadLocation("Europe/Stockholm")
	if got, want := resp.Header.Get("Content-Disposition"), "mmp-updates-by-device-"+p.now.In(zone).Format("20060102")+".csv"; !strings.HasSuffix(got, want) {
		t.Errorf("file date in the server's zone: %q, want ...%q", got, want)
	}
}

// Period choice and its limit by the patch-status retention.
func TestPatchReportPeriods(t *testing.T) {
	p := newPatchWorld(t)
	p.seed()
	b := p.signedIn(p.user("olle", "both", "admin"))
	chip := func(body, label string) string {
		m := regexp.MustCompile(`<a class="chip( on)?" href="/reports/patch\?days=\d+"[^>]*>` + label + `</a>`).FindStringSubmatch(body)
		if m == nil {
			return "absent"
		}
		return strings.TrimSpace(m[1])
	}
	for ask, want := range map[string]string{"": "7", "7": "7", "30": "30", "90": "90", "5": "7", "abc": "7", "-3": "7", "999": "7"} {
		_, body := b.get("/reports/patch?days=" + ask)
		if !strings.Contains(body, "Period: the last "+want+" days") {
			t.Errorf("days=%q: not %s days", ask, want)
		}
		if chip(body, "Last "+want+" days") != "on" || chip(body, "Last 7 days") == "absent" || chip(body, "Last 90 days") == "absent" {
			t.Errorf("days=%q: chips", ask)
		}
	}
	// The 90 day chart has 91 bars' rows.
	_, body := b.get("/reports/patch?days=90")
	if n := strings.Count(body, "<tr><td class=\"nowrap\">20"); n < 91 {
		t.Errorf("90 days: %d table rows", n)
	}
	// Retention of 60 days: 90 isn't offered, and a request for it gets 30 with the reason.
	if err := patchstate.SetRetention(p.ctx, p.admin(), "test", 60*86400); err != nil {
		t.Fatal(err)
	}
	_, body = b.get("/reports/patch?days=90")
	if !strings.Contains(body, "Period: the last 30 days") || !strings.Contains(body, "kept for 60 days") || chip(body, "Last 90 days") != "absent" || chip(body, "Last 30 days") != "on" {
		t.Errorf("limited by retention: %.0s", body)
	}
	_, body = b.get("/reports/patch")
	if chip(body, "Last 90 days") != "absent" || !strings.Contains(body, "kept for 60 days") || chip(body, "Last 7 days") != "on" {
		t.Error("the default page with a short retention")
	}
	if err := patchstate.SetRetention(p.ctx, p.admin(), "test", 30*86400); err != nil {
		t.Fatal(err)
	}
	_, body = b.get("/reports/patch?days=30")
	if chip(body, "Last 30 days") != "on" || chip(body, "Last 90 days") != "absent" {
		t.Error("retention of exactly 30 days still offers 30")
	}
}

// Nothing to chart: no scans, no software changes, no devices.
func TestPatchReportEmpty(t *testing.T) {
	p := newPatchWorld(t)
	b := p.signedIn(p.user("olle", "both", "admin"))
	resp, body := b.get("/reports/patch?days=30")
	if resp.StatusCode != 200 {
		t.Fatalf("%d", resp.StatusCode)
	}
	for _, want := range []string{"No scan was known on any day of this period, so there is nothing to chart.", "No software change was seen in this period.", "no scan-based comparison",
		"Needs attention", "2 of 2 devices", "Never scanned", "No security update is missing", "None."} {
		if !strings.Contains(body, want) {
			t.Errorf("empty report lacks %q", want)
		}
	}
	if strings.Contains(body, `<svg class="chart"`) || strings.Contains(body, "<details") {
		t.Error("a chart without data")
	}
	p.admin().Exec("UPDATE devices SET state = 'retired'")
	resp, body = b.get("/reports/patch")
	if resp.StatusCode != 200 || !strings.Contains(body, "No device is active") || strings.Contains(body, `<svg class="chart"`) || !strings.Contains(body, "No active device.") {
		t.Errorf("no devices: %d", resp.StatusCode)
	}
	// Only software changes: that chart is drawn alone.
	p2 := newPatchWorld(t)
	p2.seedSoftware()
	b2 := p2.signedIn(p2.user("olle", "both", "admin"))
	_, body = b2.get("/reports/patch")
	ids := map[string]bool{}
	for _, m := range svgRe.FindAllStringSubmatch(body, -1) {
		ids[m[1]] = true
	}
	if len(ids) != 1 || !ids["tc-software"] || !strings.Contains(body, "nothing to chart") {
		t.Errorf("software only: %v", ids)
	}
}

// Host names, update titles and software names are device text: the report shows them as text.
func TestPatchReportEscaping(t *testing.T) {
	p := newPatchWorld(t)
	p.seedSoftware()
	p.seedScans()
	const img = `<img src=x onerror=alert(1)>`
	db := p.admin()
	db.Exec("UPDATE devices SET hostname_reported = ? WHERE device_id = ?", img, p.win)
	db.Exec("UPDATE devices SET hostname_reported = ? WHERE device_id = ?", hostileName, p.lin)
	db.Exec("UPDATE device_missing SET title = ?, kb = ? WHERE device_id = ? AND ord = 0", `<b>"title"</b>`, `KB<i>1</i>`, p.win)
	db.Exec("UPDATE device_missing SET name = ?, security = 1 WHERE device_id = ? AND ord = 0", img, p.lin)
	b := p.signedIn(p.user("<script>alert(3)</script>", "both", "admin"))
	_, body := b.get("/reports/patch")
	for _, raw := range []string{`<script>alert`, `<img src=x`, `<b>`, `<i>1`} {
		if strings.Contains(body, raw) {
			t.Errorf("unescaped %q", raw)
		}
	}
	if eventAttr.MatchString(body) || styleAttr.MatchString(body) {
		t.Error("an event handler or style attribute")
	}
	for _, want := range []string{"&lt;img src=x onerror=alert(1)&gt;", "&lt;script&gt;alert(1)&lt;/script&gt;", "&lt;b&gt;&#34;title&#34;&lt;/b&gt;"} {
		if !strings.Contains(body, want) {
			t.Errorf("lacks the escaped %q", want)
		}
	}
}
