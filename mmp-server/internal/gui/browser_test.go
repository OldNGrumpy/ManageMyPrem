// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mmp/common/devtrust"
	"mmp/common/payload"
	"mmp/common/testauthn"
	"mmp/common/webauthn"
	"mmp/server/internal/adminapi"
	"mmp/server/internal/approveclient"
	"mmp/server/internal/config"
	"mmp/server/internal/fixture"
	"mmp/server/internal/gui"
	"mmp/server/internal/jobs"
	"mmp/server/internal/notify"
	"mmp/server/internal/oidc"
	"mmp/server/internal/oidc/oidctest"
	"mmp/server/internal/rbac"
	"mmp/server/internal/rollout"
	"mmp/server/internal/scheduler"
	"mmp/server/internal/settings"
	"mmp/server/internal/standingstore"
	"mmp/server/internal/standingwatch"
)

// TestBrowser drives the GUI in headless Chromium through testdata/browser.py (Playwright) with a CDP virtual
// authenticator that holds the same ES256 key as a registered credential: sign-in, every main page (with a
// screenshot each), a job created through the form, and a job approved in the browser. Chromium refuses WebAuthn on
// a page with TLS errors, so this run serves the GUI over http://localhost (a secure context); the lab runs it on
// https :9443. The script fails on any console error, CSP violation included. Set MMP_GUI_BROWSER=1 to run it;
// MMP_GUI_SHOTS=DIR keeps the screenshots.
func TestBrowser(t *testing.T) {
	if os.Getenv("MMP_GUI_BROWSER") == "" {
		t.Skip("MMP_GUI_BROWSER not set")
	}
	if ca == nil {
		var err error
		if ca, err = testauthn.NewTestCA(); err != nil {
			t.Fatal(err)
		}
	}
	change := fixture.Script("lab.pkg.upgrade", "echo upgraded\n", "text")
	change.Risk, change.Name = "change", "Upgrade packages"
	scan := fixture.Script("lab.wua.scan", "Get-Date\n", "json")
	scan.Name, scan.Interpreter = "Windows Update scan", "powershell"
	scan.OS = []payload.TaskOS{{Family: "windows", MinVersion: "10.0"}}
	list := fixture.Script("lab.pkg.list", "dnf -q check-update || true\n", "text")
	list.Name = "List package updates"
	list.OS = []payload.TaskOS{{Family: "ubuntu", MinVersion: "22.04"}, {Family: "rhel", MinVersion: "9"}}
	pt := paramTask()
	pt.Name = "Check a folder"
	f := fixture.New(t, append([]payload.Task{change, scan, list, pt}, patchTasks()...)...)
	ctx := context.Background()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf("http://localhost:%d", ln.Addr().(*net.TCPAddr).Port)
	cfg := &config.Config{InstallationID: f.Installation, TrustRootKeyIDs: []string{f.Keys.RootKeyID()}}
	cfg.Admin.RPID, cfg.Admin.ServerName, cfg.Admin.Origins = "localhost", "localhost", []string{base}
	lg := log.New(os.Stderr, "gui: ", 0)
	api, err := adminapi.New(cfg, f.DB, lg)
	if err != nil {
		t.Fatal(err)
	}
	g := &gui.Server{DB: f.DB, Auth: api.Auth, Approvals: api.Approvals, Rollouts: api.Rollouts, Enroll: api.Enroll, Signer: f.JobKey,
		InstallationID: f.Installation, TrustRoots: cfg.TrustRootKeyIDs, Origins: cfg.Admin.Origins, Log: lg}
	ncfg := &config.Config{}
	ncfg.Notify.SMTP = &config.SMTP{Host: "smtp.example.com", Port: 587, TLS: "starttls", From: "mmp@example.com", Auth: "password", Username: "mmp-relay"}
	ncfg.Notify.GUIURL = base
	g.Notify = notify.New(ncfg, f.DB, lg)
	if err := g.Init(); err != nil {
		t.Fatal(err)
	}
	api.GUI = g.Handler()
	rbac.EnsureDefaults(ctx, f.DB)
	// Slice 11b: the fake OIDC provider on 127.0.0.1 (another site than localhost, so its redirect back is cross-site
	// as with a real provider); alice is in mmp-admins, mapped to admin.
	idp := oidctest.New(t)
	pc := config.OIDCProvider{Name: "kc", DisplayName: "Keycloak", Issuer: idp.Issuer, ClientID: idp.ClientID, ClientSecretCredential: "x",
		GroupsClaim: "groups", UsernameClaim: "preferred_username", RedirectURL: base + "/auth/oidc/kc/callback",
		RequiredClaims: map[string][]string{"amr": {"hwk"}}, PhishingResistant: true, PostLogoutRedirectURL: base + "/login"}
	op, err := oidc.NewProvider(pc, idp.ClientSecret)
	if err != nil {
		t.Fatal(err)
	}
	g.OIDC = &oidc.Service{DB: f.DB, Auth: api.Auth, Providers: []*oidc.Provider{op}, Log: lg}
	if _, err := (&oidc.Admin{DB: f.DB, Providers: []config.OIDCProvider{pc}}).AddMapping(ctx, "kc", "mmp-admins", "admin", "admin:root"); err != nil {
		t.Fatal(err)
	}
	idp.AddUser(&oidctest.User{Sub: "u-alice", Username: "alice", Groups: []string{"mmp-admins"}, Claims: map[string]any{"amr": []string{"hwk"}}})
	idp.SignIn("u-alice")
	// N335: like Entra, exp = auth_time + max_age; the first sign-in's auth_time is 10 minutes old, so the Users
	// action needs a step-up, which (prompt=login) is fresh.
	idp.ExpFromMaxAge = true
	idp.AuthTimeFunc = func(prompt string) int64 {
		if prompt == "login" {
			return time.Now().Unix()
		}
		return time.Now().Add(-10 * time.Minute).Unix()
	}
	srv := httptest.NewUnstartedServer(api.Handler())
	srv.Listener.Close()
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)

	// ada, an admin with an ES256 key; a POLICY that lists her and allows browser approvals of jobs from base.
	u, _ := api.Auth.CreateUser(ctx, "ada", false)
	rbac.Bind(ctx, f.DB, u.ID, "admin")
	code, _ := api.Auth.RegistrationCode(ctx, u.ID, "both", "test")
	a := testauthn.MustNew(webauthn.AlgES256)
	a.Browser = true
	reg, err := (&approveclient.Client{BaseURL: srv.URL, ServerName: "localhost", HTTP: srv.Client()}).Register(u.ID, "both", code, &testBackend{a})
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, f: f, ctx: ctx}
	cls := devtrust.DefaultClass()
	cls.ApprovalRequiredForChange, cls.AllowStandingApprovals = true, true
	cls.MaintenanceWindows = append(cls.MaintenanceWindows, payload.Window{ID: "lab-night", Days: []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"},
		Start: "02:00", End: "03:00", TZ: "Europe/Stockholm"})
	be, _ := f.Keys.Baseline(2, time.Now().Unix(), map[string]payload.ClassBaseline{"lab": cls})
	f.Import(t, be)

	// Lab-like data for the screenshots.
	f.DB.Exec("UPDATE devices SET hostname_reported = 'ubuntu-host', client_version = '0.11.0' WHERE device_id = ?", f.DeviceID)
	hosts := map[string]string{"ubuntu-host": f.DeviceID}
	keys := map[string]ed25519.PrivateKey{"ubuntu-host": f.ExecutorPriv}
	for _, h := range [][2]string{{"rhel-host", "rhel"}, {"WS2025-HOST", "windows"}, {"WIN11-HOST", "windows"}} {
		id, key := f.AddDevice(t, h[0], h[1])
		keys[h[0]] = key
		f.DB.Exec("UPDATE devices SET hostname_reported = ?, client_version = '0.11.0', last_seen_at = NOW(6), key_storage = IF(os_family = 'windows', 'tpm', NULL) WHERE device_id = ?", h[0], id)
		hosts[h[0]] = id
	}
	browserPolicy(w, &user{name: "ada", id: u.ID, keyID: reg.KeyID, a: a}, base) // after the devices: their records use the fixture's RP ID
	f.DB.Exec("UPDATE devices SET last_seen_at = NOW(6), held = '{\"policy\":3,\"baseline\":2,\"catalog\":1,\"revocation\":0,\"settings\":2}'")
	f.DB.Exec("UPDATE device_record_drafts SET state = 'signed' WHERE state = 'pending'") // AddDevice imported the records directly
	cr := f.Creator
	for _, j := range []struct{ host, task, state string }{{"ubuntu-host", "lab.uptime", "finished"}, {"rhel-host", "lab.pkg.list", "finished"},
		{"WS2025-HOST", "lab.wua.scan", "failed"}, {"WIN11-HOST", "lab.wua.scan", "queued"}, {"ubuntu-host", "lab.pkg.list", "delivered"}} {
		id, _, err := cr.Create(ctx, jobs.Request{DeviceID: hosts[j.host], TaskDigest: f.Tasks[j.task], CreatedBy: "user:" + u.ID})
		if err != nil {
			t.Logf("seed job %s on %s: %v", j.task, j.host, err)
			continue
		}
		f.DB.Exec("UPDATE jobs SET state = ? WHERE job_id = ?", j.state, id)
	}
	seedBrowserPatch(w, hosts, keys)
	// A finished job with parameters, a label and the window option, for "Run again".
	again, _, err := cr.Create(ctx, jobs.Request{DeviceID: hosts["ubuntu-host"], TaskDigest: f.Tasks["lab.params"], CreatedBy: "user:" + u.ID, Label: "Check the log folder",
		OutsideWindow: true, Params: map[string]any{"count": 3, "dry": true, "path": "/var/log/my app", "hosts": []string{"alpha", "beta"}, "note": "a=b"}})
	if err != nil {
		t.Fatal(err)
	}
	f.DB.Exec("UPDATE jobs SET state = 'finished' WHERE job_id = ?", again)
	pending, _, st, err := cr.CreateWithState(ctx, jobs.Request{DeviceID: hosts["ubuntu-host"], TaskDigest: f.Tasks["lab.pkg.upgrade"],
		Params: map[string]any{}, CreatedBy: "user:" + u.ID})
	if err != nil || st != "awaiting_approval" {
		t.Fatal(st, err)
	}
	now := time.Now().Unix()
	for i, m := range []struct{ host, level, src, msg string }{
		{"rhel-host", "error", "journald", "ops-test password=*** from the guide check"},
		{"WIN11-HOST", "error", "eventlog:Application", "ops-test token=*** from the guide check"},
		{"WS2025-HOST", "error", "eventlog:Application", "Application or service 'MMP Executor' could not be shut down."},
		{"ubuntu-host", "critical", "journald", `<script>alert("not markup")</script> shown as text`},
	} {
		f.DB.Exec(`INSERT INTO log_entries (device_id, batch_seq, ts, source, level, message, fields) VALUES (?, 1, ?, ?, ?, ?, '{}')`,
			hosts[m.host], now-int64(i*120), m.src, m.level, m.msg)
	}
	f.DB.Exec(`INSERT INTO alerts (kind, severity, device_id, object_ref, data, state, created_at) VALUES
		('logs_dropped', 'warning', ?, 'logs:1', '{"dropped":12}', 'open', NOW(6)),
		('job_rejected_by_device', 'high', ?, 'job:x', '{"code":"E_TASK_UNKNOWN"}', 'open', NOW(6))`, hosts["WS2025-HOST"], hosts["ubuntu-host"])
	for _, in := range []notify.RecipientInput{{Address: "oncall@example.com", MinSeverity: "high", Note: "on call this week"},
		{Address: "patching@example.com", MinSeverity: "warning", Kinds: []string{"missing_critical", "scan_too_old"}}} {
		if _, err := notify.AddRecipient(ctx, f.DB, "admin:root", in); err != nil {
			t.Fatal(err)
		}
	}
	f.DB.Exec(`INSERT INTO notify_outbox (recipient_id, address, kind, subject, body, alert_ids, severity, state, attempts, next_attempt_at, last_error, created_at, sent_at) VALUES
		(NULL, 'oncall@example.com', 'alerts', '[MMP] 2 alerts: high', 'b', '[1,2]', 'high', 'sent', 1, NULL, NULL, NOW(6), NOW(6)),
		(NULL, 'patching@example.com', 'alerts', '[MMP] 1 alert: warning', 'b', '[1]', 'warning', 'queued', 2, NOW(6) + INTERVAL 10 MINUTE, 'connect: dial tcp: connection refused', NOW(6), NULL),
		(NULL, 'old@example.com', 'alerts', '[MMP] 1 alert: error', 'b', '[2]', 'error', 'failed', 6, NULL, 'rcpt: 550 mailbox unavailable', NOW(6), NULL)`)
	sa, _, err := (&standingstore.Store{DB: f.DB, InstallationID: f.Installation}).Create(ctx, payload.StandingApproval{
		Tasks: []payload.StandingTask{{TaskID: "lab.wua.scan"}}, DeviceIDs: []string{hosts["WS2025-HOST"], hosts["WIN11-HOST"]}, MaxJobsPerDevicePerDay: 2,
		Purpose: "Windows lab: daily Windows Update scan", ValidUntil: now + 30*86400}, "admin:root")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scheduler.Put(ctx, f.DB, scheduler.Schedule{Name: "windows-wua-scan", TaskDigest: f.Tasks["lab.wua.scan"], RRule: "FREQ=DAILY;BYHOUR=7;BYMINUTE=20",
		TZ: "Europe/Stockholm", StandingID: sa.StandingID, Rule: settings.Rule{DeviceIDs: []string{hosts["WS2025-HOST"], hosts["WIN11-HOST"]}}}, "admin:root"); err != nil {
		t.Fatal(err)
	}
	// N385: a schedule whose standing approval lists only this version of the scan task can't move to a new version.
	pin, _, err := (&standingstore.Store{DB: f.DB, InstallationID: f.Installation}).Create(ctx, payload.StandingApproval{
		Tasks: []payload.StandingTask{{TaskID: "lab.wua.scan", TaskDigests: []string{f.Tasks["lab.wua.scan"]}}}, DeviceIDs: []string{hosts["WIN11-HOST"]},
		MaxJobsPerDevicePerDay: 1, Purpose: "WIN11 only: this scan version", ValidUntil: now + 30*86400}, "admin:root")
	if err != nil {
		t.Fatal(err)
	}
	// A signed (active) one for the New schedule form to offer; no seeded schedule uses it.
	formSA, _, err := (&standingstore.Store{DB: f.DB, InstallationID: f.Installation}).Create(ctx, payload.StandingApproval{
		Tasks: []payload.StandingTask{{TaskID: "lab.wua.scan"}}, DeviceIDs: []string{hosts["WIN11-HOST"]}, MaxJobsPerDevicePerDay: 2,
		Purpose: "WIN11: Windows Update scan, twice a day at most", ValidUntil: now + 60*86400}, "admin:root")
	if err != nil {
		t.Fatal(err)
	}
	f.DB.Exec("UPDATE standing_approvals SET state = 'active', approvers = JSON_ARRAY(?) WHERE standing_id = ?", u.ID, formSA.StandingID)
	// Standing approvals that run out: one signed and ending in 3 days that a schedule uses (the page offers Renew), and
	// one that is already renewed (a pending renewal waits for its signature).
	expSA, _, err := (&standingstore.Store{DB: f.DB, InstallationID: f.Installation}).Create(ctx, payload.StandingApproval{
		Tasks: []payload.StandingTask{{TaskID: "lab.uptime"}}, DeviceIDs: []string{hosts["ubuntu-host"]}, MaxJobsPerDevicePerDay: 2,
		Purpose: "Ubuntu: nightly uptime check", ValidFrom: now - 27*86400, ValidUntil: now + 3*86400}, "admin:root")
	if err != nil {
		t.Fatal(err)
	}
	f.DB.Exec("UPDATE standing_approvals SET state = 'active', approvers = JSON_ARRAY(?) WHERE standing_id = ?", u.ID, expSA.StandingID)
	if _, err := scheduler.Put(ctx, f.DB, scheduler.Schedule{Name: "ubuntu-uptime-nightly", TaskDigest: f.Tasks["lab.uptime"], RRule: "FREQ=DAILY;BYHOUR=3;BYMINUTE=30",
		TZ: "Europe/Stockholm", StandingID: expSA.StandingID, Rule: settings.Rule{DeviceIDs: []string{hosts["ubuntu-host"]}}}, "admin:root"); err != nil {
		t.Fatal(err)
	}
	renSA, _, err := (&standingstore.Store{DB: f.DB, InstallationID: f.Installation}).Create(ctx, payload.StandingApproval{
		Tasks: []payload.StandingTask{{TaskID: "lab.uptime"}}, DeviceIDs: []string{hosts["rhel-host"]}, MaxJobsPerDevicePerDay: 1,
		Purpose: "RHEL: weekly uptime check", ValidFrom: now - 80*86400, ValidUntil: now + 5*86400}, "admin:root")
	if err != nil {
		t.Fatal(err)
	}
	f.DB.Exec("UPDATE standing_approvals SET state = 'active', approvers = JSON_ARRAY(?) WHERE standing_id = ?", u.ID, renSA.StandingID)
	if _, _, err := (&standingstore.Store{DB: f.DB, InstallationID: f.Installation}).Renew(ctx, renSA.StandingID, "admin:root", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := (&standingwatch.Watcher{DB: f.DB, Now: time.Now}).Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := scheduler.Put(ctx, f.DB, scheduler.Schedule{Name: "win11-scan-pinned", TaskDigest: f.Tasks["lab.wua.scan"], RRule: "FREQ=WEEKLY;BYDAY=SU;BYHOUR=6",
		TZ: "Europe/Stockholm", StandingID: pin.StandingID, Rule: settings.Rule{DeviceIDs: []string{hosts["WIN11-HOST"]}}}, "admin:root"); err != nil {
		t.Fatal(err)
	}
	// A schedule by tag, monthly on day 15: it was matched with ubuntu-host and rhel-host tagged canary; since then
	// WIN11-HOST got the tag and rhel-host lost it (the schedule page offers to update its matching).
	for _, h := range []string{"ubuntu-host", "rhel-host"} {
		f.DB.Exec("INSERT INTO device_tags (device_id, tag) VALUES (?, 'canary')", hosts[h])
	}
	if _, err := scheduler.Put(ctx, f.DB, scheduler.Schedule{Name: "canary-uptime", TaskDigest: f.Tasks["lab.uptime"], RRule: "FREQ=MONTHLY;BYMONTHDAY=15;BYHOUR=3;BYMINUTE=0",
		TZ: "Europe/Stockholm", Rule: settings.Rule{Tags: []string{"canary"}}}, "user:"+u.ID); err != nil {
		t.Fatal(err)
	}
	f.DB.Exec("INSERT INTO device_tags (device_id, tag) VALUES (?, 'canary')", hosts["WIN11-HOST"])
	f.DB.Exec("DELETE FROM device_tags WHERE device_id = ? AND tag = 'canary'", hosts["rhel-host"])
	(&scheduler.Engine{DB: f.DB, Creator: cr, Now: time.Now}).Tick(ctx)
	if _, err := api.Rollouts.Create(ctx, rollout.CreateRequest{Name: "uptime check", TaskDigest: f.Tasks["lab.uptime"],
		DeviceIDs: []string{hosts["ubuntu-host"], hosts["rhel-host"], hosts["WS2025-HOST"], hosts["WIN11-HOST"]}, Auth: "none", CreatedBy: "user:" + u.ID}); err != nil {
		t.Fatal(err)
	}
	enrollSvc := api.Enroll
	enrollSvc.CreateToken(ctx, "user:"+u.ID, 24*time.Hour, []string{"lab"}, "WS2019-HOST reinstall")

	dir := t.TempDir()
	shots := os.Getenv("MMP_GUI_SHOTS")
	if shots == "" {
		shots = filepath.Join(dir, "shots")
	}
	os.MkdirAll(shots, 0o755)
	conf := map[string]any{"base": base, "user": "ada", "credential_id": base64.StdEncoding.EncodeToString(a.CredentialID),
		"private_key": base64.StdEncoding.EncodeToString(a.PKCS8), "rp_id": "localhost", "approve_job": pending, "device": hosts["WIN11-HOST"], "job_device": hosts["ubuntu-host"],
		"rhel_device": hosts["rhel-host"], "task": f.Tasks["lab.uptime"], "batch_task": f.Tasks["lab.wua.scan"], "standing": sa.StandingID, "shots": shots, "again_job": again, "change_task": f.Tasks["lab.pkg.upgrade"], "form_standing": formSA.StandingID, "expiring": expSA.StandingID, "again_task": f.Tasks["lab.params"]}
	cb, _ := json.Marshal(conf)
	confPath := filepath.Join(dir, "conf.json")
	os.WriteFile(confPath, cb, 0o600)
	script, _ := filepath.Abs("testdata/browser.py")
	cmd := exec.Command("python3", "-I", script, confPath)
	out, err := cmd.CombinedOutput()
	t.Logf("browser:\n%s", out)
	if err != nil {
		t.Fatalf("browser run: %v", err)
	}
	f.DB.QueryRow("SELECT state FROM jobs WHERE job_id = ?", pending).Scan(&st)
	if st != "ready" {
		t.Fatalf("the job approved in the browser is %s", st)
	}
	var created int
	f.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE device_id = ? AND created_by = ? AND task_digest = ?", hosts["ubuntu-host"], "user:"+u.ID, f.Tasks["lab.uptime"]).Scan(&created)
	var oidcLogins int
	f.DB.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'auth.login' AND object_ref = 'oidc:kc'").Scan(&oidcLogins)
	if oidcLogins != 2 {
		t.Fatalf("OIDC sign-ins in the audit log (sign-in and step-up): %d", oidcLogins)
	}
	var stepUps, left int
	f.DB.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'auth.login' AND object_ref = 'oidc:kc' AND JSON_EXTRACT(data, '$.step_up') = true").Scan(&stepUps)
	f.DB.QueryRow("SELECT COUNT(*) FROM sessions WHERE oidc_provider = 'kc'").Scan(&left)
	if stepUps != 1 || left != 0 {
		t.Fatalf("step-ups %d, OIDC sessions left %d (the replaced and the signed-out one must be gone)", stepUps, left)
	}
	if idp.LastLogout.Get("id_token_hint") == "" || idp.LastLogout.Get("post_logout_redirect_uri") != base+"/login" {
		t.Fatalf("RP-initiated logout from the browser: %v", idp.LastLogout)
	}
	if created < 2 {
		t.Fatalf("the job created in the browser is missing (%d)", created)
	}
	var origin string
	f.DB.QueryRow("SELECT JSON_UNQUOTE(JSON_EXTRACT(data, '$.origin')) FROM audit_log WHERE action = 'auth.login' AND object_ref <> 'oidc:kc' ORDER BY seq DESC LIMIT 1").Scan(&origin)
	if origin != base {
		t.Fatalf("sign-in origin %q, want the browser's %q", origin, base)
	}
	_ = http.StatusOK
	_ = strings.TrimSpace
}

// browserPolicy imports a POLICY listing u as approver with browser approvals of jobs from origin.
func browserPolicy(w *world, u *user, origin string) {
	w.policyOrigin(u, origin)
}

// seedBrowserPatch gives the four hosts patch state through the real intake: WIN11-HOST has a history (scans over
// nine days, an install by a job, a build change) and a newest scan with more updates found than listed; WS2025-HOST's
// scan is too old; ubuntu-host knows its security updates and has installed since its scan; rhel-host can't tell
// security updates apart.
func seedBrowserPatch(w *world, hosts map[string]string, keys map[string]ed25519.PrivateKey) {
	now, day := time.Now().Unix(), int64(86400)
	win, ws, ub, rh := hosts["WIN11-HOST"], hosts["WS2025-HOST"], hosts["ubuntu-host"], hosts["rhel-host"]
	scan := func(task, host string, state string, at int64, st map[string]any) string {
		return w.postResult(task, hosts[host], keys[host], state, at, st)
	}
	row := func(i int, sev any, title string) map[string]any { return wuaRow(i, title, sev) }
	// WIN11-HOST: a month of life in a few objects.
	w.postInventory(win, keys["WIN11-HOST"], 1, now-9*day, withSections(winInventory(1000, false, "KB5000001", "KB5000002"), swProgs("7-Zip", "23.01", "Igor Pavlov", "Contoso Agent", "1.0", "Contoso")))
	scan("lab.patch.wua.scan", "WIN11-HOST", "finished", now-9*day, wuaScanResult(false, map[string]any{"critical": 0, "important": 2, "moderate": 1, "low": 0, "unrated": 0},
		row(3, "Important", "2026-11 Security Update for Windows 11 24H2"), row(4, "Important", "2026-11 .NET Security Update"), row(5, "Moderate", "Servicing stack update")))
	scan("lab.patch.wua.scan", "WIN11-HOST", "finished", now-6*day, wuaScanResult(false, map[string]any{"critical": 1, "important": 2, "moderate": 1, "low": 0, "unrated": 1},
		row(3, "Important", "2026-11 Security Update for Windows 11 24H2"), row(4, "Important", "2026-11 .NET Security Update"), row(5, "Moderate", "Servicing stack update"),
		row(6, "Critical", "2026-12 Cumulative Update for Windows 11 24H2"), row(7, nil, "Microsoft Defender definition update")))
	scan("lab.patch.wua.install", "WIN11-HOST", "finished", now-5*day, wuaInstallResult("KB5000003", "KB5000004"))
	w.postInventory(win, keys["WIN11-HOST"], 2, now-4*day, withSections(winInventory(2000, false, "KB5000001", "KB5000002", "KB5000003", "KB5000004"), swProgs("7-Zip", "24.08", "Igor Pavlov", "Contoso Agent", "1.0", "Contoso", "Fabrikam Editor", "3.2", "Fabrikam")))
	scan("lab.patch.wua.scan", "WIN11-HOST", "finished", now-2*day, wuaScanResult(false, map[string]any{"critical": 1, "important": 0, "moderate": 1, "low": 0, "unrated": 1},
		row(6, "Critical", "2026-12 Cumulative Update for Windows 11 24H2"), row(5, "Moderate", "Servicing stack update"), row(7, nil, "Microsoft Defender definition update")))
	var rows []map[string]any
	for i := 0; i < 100; i++ {
		switch {
		case i == 0:
			rows = append(rows, row(6, "Critical", "2026-12 Cumulative Update for Windows 11 24H2"))
		case i < 9:
			rows = append(rows, row(100+i, "Critical", fmt.Sprintf("2026-12 Security Update %d for Windows 11 24H2", i)))
		default:
			rows = append(rows, row(100+i, "Important", fmt.Sprintf("2026-12 Update %d for Windows 11 24H2", i)))
		}
	}
	scan("lab.patch.wua.scan", "WIN11-HOST", "finished", now-2400, wuaScanResult(true, map[string]any{"critical": 9, "important": 150, "moderate": 40, "low": 10, "unrated": 5}, rows...))
	w.postInventory(win, keys["WIN11-HOST"], 3, now-1800, winInventory(3000, true, "KB5000001", "KB5000002", "KB5000003", "KB5000004", "KB5000009"))
	// WS2025-HOST: a clean scan, but five days ago; a restart waits; the newest attempt failed.
	w.postInventory(ws, keys["WS2025-HOST"], 1, now-5*day, winInventory(500, true, "KB5000001"))
	scan("lab.patch.wua.scan", "WS2025-HOST", "finished", now-5*day, wuaScanResult(false, map[string]any{"critical": 0, "important": 0, "moderate": 0, "low": 0, "unrated": 0}))
	scan("lab.patch.wua.scan", "WS2025-HOST", "failed", now-3600, map[string]any{"source_used": "wsus", "source_endpoint": "https://wsus.example.test:8531",
		"held_back": map[string]any{"deferral_active": false}, "truncated": false, "reason": "update_server_unavailable", "updates": []any{},
		"counts": map[string]any{"critical": 0, "important": 0, "moderate": 0, "low": 0, "unrated": 0}})
	// ubuntu-host: security updates known, a restart pending, packages upgraded since the scan.
	rep := func(id, url, class string, age int) map[string]any {
		return map[string]any{"id": id, "manager": "apt", "url": url, "revision": 1, "revision_source": "date", "signed_metadata": true, "class": class, "age_s": age}
	}
	w.postInventory(ub, keys["ubuntu-host"], 1, now-9*day, withSections(linInventory("ubuntu", "24.04", "6.8.0-40-generic", false), swPkgs("openssl", "3.0.13-0ubuntu3.4", "libssl3t64", "3.0.13-0ubuntu3.4", "vim", "9.1")))
	var pk []map[string]any
	for _, n := range []string{"openssl", "libssl3t64", "linux-image-generic", "linux-headers-generic"} {
		pk = append(pk, pkgRow(n, true))
	}
	for i := 0; i < 12; i++ {
		pk = append(pk, pkgRow(fmt.Sprintf("libexample%d", i), false))
	}
	scan("lab.patch.pkg.list", "ubuntu-host", "finished", now-3*3600, pkgListResult(true, pk...))
	scan("lab.patch.pkg.upgrade", "ubuntu-host", "finished", now-3600, pkgUpgradeResult())
	w.postInventory(ub, keys["ubuntu-host"], 2, now-1800, linInventory("ubuntu", "24.04", "6.8.0-41-generic", true,
		rep("ubuntu-main", "https://archive.ubuntu.example.test/ubuntu", "update", 3600), rep("ubuntu-security", "https://security.ubuntu.example.test/ubuntu", "update", 5400),
		rep("vendor-tools", "https://packages.vendor.example.test/apt", "static", 86400*40)))
	// rhel-host: dnf can't say which updates are security updates.
	var rp []map[string]any
	for i := 0; i < 20; i++ {
		rp = append(rp, pkgRow(fmt.Sprintf("rhel-pkg%d", i), false))
	}
	w.postInventory(rh, keys["rhel-host"], 1, now-1800, linInventory("rhel", "9.4", "5.14.0-427.el9", false))
	scan("lab.patch.pkg.list", "rhel-host", "finished", now-2*3600, pkgListResult(false, rp...))
}
