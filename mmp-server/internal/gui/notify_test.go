// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui_test

import (
	"bufio"
	"io"
	"log"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"mmp/server/internal/config"
	"mmp/server/internal/notify"
)

// plainSMTP is a minimal SMTP server without TLS (the config says tls none, plaintext true): it takes every mail.
type plainSMTP struct {
	ln   net.Listener
	mu   sync.Mutex
	rcpt []string
}

func newPlainSMTP(t *testing.T) *plainSMTP {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &plainSMTP{ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.serve(c)
		}
	}()
	return p
}

func (p *plainSMTP) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	io.WriteString(c, "220 fake ESMTP\r\n")
	data := false
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if data {
			if line == "." {
				data = false
				io.WriteString(c, "250 queued\r\n")
			}
			continue
		}
		switch cmd := strings.ToUpper(line); {
		case strings.HasPrefix(cmd, "EHLO"):
			io.WriteString(c, "250 fake\r\n")
		case strings.HasPrefix(cmd, "RCPT TO:"):
			p.mu.Lock()
			p.rcpt = append(p.rcpt, strings.Trim(line[len("RCPT TO:"):], "<> "))
			p.mu.Unlock()
			io.WriteString(c, "250 ok\r\n")
		case cmd == "DATA":
			data = true
			io.WriteString(c, "354 go\r\n")
		case cmd == "QUIT":
			io.WriteString(c, "221 bye\r\n")
			return
		default:
			io.WriteString(c, "250 ok\r\n")
		}
	}
}

func (p *plainSMTP) cfg() *config.Config {
	c := &config.Config{}
	c.Notify.SMTP = &config.SMTP{Host: "127.0.0.1", Port: p.ln.Addr().(*net.TCPAddr).Port, TLS: "none", Plaintext: true, From: "mmp@example.com", Auth: "none", TimeoutS: 10}
	return c
}

func auditCount(w *world, action string) int {
	var n int
	w.f.DB.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = ?", action).Scan(&n)
	return n
}

// The Notifications page: it needs manage-devices (hidden link and 403 otherwise), shows the mail server without
// secrets, and refuses every write for a user without the permission.
func TestNotificationsPermissions(t *testing.T) {
	w := newWorld(t)
	w.g.Notify = notify.New(&config.Config{}, w.f.DB, log.New(io.Discard, "", 0))
	admin, op := w.user("olle", "both", "admin"), w.user("carol", "login", "operator")
	ba, bo := w.signedIn(admin), w.signedIn(op)
	resp, body := ba.get("/notifications")
	if resp.StatusCode != 200 || !strings.Contains(body, `href="/notifications"`) || !strings.Contains(body, "Not configured: no mail is sent") ||
		!strings.Contains(body, "notify.smtp") || !strings.Contains(body, "No recipients yet") {
		t.Fatalf("admin: %d\n%s", resp.StatusCode, body)
	}
	resp, body = bo.get("/notifications")
	if resp.StatusCode != 403 {
		t.Errorf("operator: %d", resp.StatusCode)
	}
	_, body = bo.get("/")
	if strings.Contains(body, `href="/notifications"`) {
		t.Error("the navigation offers Notifications to a user without manage-devices")
	}
	for _, p := range []string{"/notifications/recipients", "/notifications/recipients/1", "/notifications/recipients/1/disable", "/notifications/recipients/1/enable", "/notifications/test",
		"/notifications/summary", "/notifications/summary/send"} {
		if resp, _ := bo.post(p, url.Values{"address": {"a@example.com"}, "to": {"a@example.com"}}, nil, false); resp.StatusCode != 403 {
			t.Errorf("operator POST %s: %d", p, resp.StatusCode)
		}
		if resp, _ := ba.post(p, url.Values{}, nil, true); resp.StatusCode != 403 { // no CSRF token
			t.Errorf("admin POST %s without CSRF token: %d", p, resp.StatusCode)
		}
	}
	if n := auditCount(w, "notify.recipient.add"); n != 0 {
		t.Errorf("%d recipients written by refused requests", n)
	}
	if n := auditCount(w, "option.set"); n != 0 || auditCount(w, "notify.summary") != 0 {
		t.Errorf("the summary was changed by refused requests")
	}
}

func TestNotificationsRecipients(t *testing.T) {
	w := newWorld(t)
	smtp := newPlainSMTP(t)
	w.g.Notify = notify.New(smtp.cfg(), w.f.DB, log.New(io.Discard, "", 0))
	admin := w.user("olle", "both", "admin")
	b := w.signedIn(admin)

	_, body := b.get("/notifications")
	for _, want := range []string{"127.0.0.1:", "mmp@example.com", ">none<", "read-only here"} {
		if !strings.Contains(body, want) {
			t.Errorf("status box lacks %q", want)
		}
	}
	if strings.Contains(body, "Not configured") {
		t.Error("a configured service is shown as not configured")
	}

	// Validation errors are shown on the page, with the form kept; nothing is written.
	for name, f := range map[string]url.Values{
		"address":  {"address": {"not an address"}, "min_severity": {"warning"}},
		"severity": {"address": {"a@example.com"}, "min_severity": {"urgent"}},
		"kind":     {"address": {"a@example.com"}, "min_severity": {"warning"}, "kind": {"Bad Kind!"}},
		"note":     {"address": {"a@example.com"}, "min_severity": {"warning"}, "note": {"two\nlines"}},
	} {
		resp, body := b.post("/notifications/recipients", f, nil, false)
		if resp.StatusCode != 400 || !strings.Contains(body, `<div class="error">`) {
			t.Errorf("%s: %d, no error shown", name, resp.StatusCode)
		}
		if name != "address" && !strings.Contains(body, `value="a@example.com"`) {
			t.Errorf("%s: the form lost the address", name)
		}
	}
	if rs, _ := notify.ListRecipients(w.ctx, w.f.DB); len(rs) != 0 {
		t.Fatalf("refused forms wrote %d recipients", len(rs))
	}

	// Add, with two kinds; a duplicate is refused.
	resp, _ := b.post("/notifications/recipients", url.Values{"address": {"ops@example.com"}, "min_severity": {"high"}, "kind": {"rollout_stopped", "scan_too_old"}, "note": {"on call"}}, nil, false)
	if resp.StatusCode != 303 || !strings.Contains(resp.Header.Get("Location"), "done=") {
		t.Fatalf("add: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, body = b.post("/notifications/recipients", url.Values{"address": {"ops@example.com"}}, nil, false)
	if resp.StatusCode != 400 || !strings.Contains(body, "already a recipient") {
		t.Errorf("duplicate: %d", resp.StatusCode)
	}
	rs, _ := notify.ListRecipients(w.ctx, w.f.DB)
	if len(rs) != 1 || rs[0].MinSeverity != "high" || strings.Join(rs[0].Kinds, ",") != "rollout_stopped,scan_too_old" || rs[0].Note != "on call" || !rs[0].Enabled {
		t.Fatalf("recipients: %+v", rs)
	}
	id := itoa(rs[0].ID)
	_, body = b.get("/notifications")
	for _, want := range []string{"ops@example.com", "rollout_stopped, scan_too_old", "on call", `title="user:` + admin.id + `">olle<`, `value="rollout_stopped" checked`,
		"can't be changed: add the new address"} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}

	// Update: filter and note; an empty kind list means all kinds. A bad value is refused and changes nothing.
	if resp, _ = b.post("/notifications/recipients/"+id, url.Values{"min_severity": {"critical"}, "note": {"x\ny"}}, nil, false); resp.StatusCode != 400 {
		t.Errorf("bad update: %d", resp.StatusCode)
	}
	if resp, _ = b.post("/notifications/recipients/"+id, url.Values{"min_severity": {"error"}, "note": {"day shift"}}, nil, false); resp.StatusCode != 303 {
		t.Fatalf("update: %d", resp.StatusCode)
	}
	r0, _ := notify.GetRecipient(w.ctx, w.f.DB, rs[0].ID)
	if r0.MinSeverity != "error" || len(r0.Kinds) != 0 || r0.Note != "day shift" || r0.Address != "ops@example.com" {
		t.Errorf("after update: %+v", r0)
	}
	if resp, _ = b.post("/notifications/recipients/999999", url.Values{"min_severity": {"error"}}, nil, false); resp.StatusCode != 404 {
		t.Errorf("update of an unknown recipient: %d", resp.StatusCode)
	}

	// Disable and enable.
	if resp, _ = b.post("/notifications/recipients/"+id+"/disable", nil, nil, false); resp.StatusCode != 303 {
		t.Fatalf("disable: %d", resp.StatusCode)
	}
	if r0, _ = notify.GetRecipient(w.ctx, w.f.DB, rs[0].ID); r0.Enabled {
		t.Error("still enabled")
	}
	_, body = b.get("/notifications")
	if !strings.Contains(body, "Disabled") || !strings.Contains(body, "/disable") && !strings.Contains(body, "/enable") {
		t.Error("the page doesn't show the disabled state")
	}
	if resp, _ = b.post("/notifications/recipients/"+id+"/enable", nil, nil, false); resp.StatusCode != 303 {
		t.Fatalf("enable: %d", resp.StatusCode)
	}
	if r0, _ = notify.GetRecipient(w.ctx, w.f.DB, rs[0].ID); !r0.Enabled {
		t.Error("not enabled again")
	}

	// Every write is audited, by the signed-in user.
	var n int
	w.f.DB.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action LIKE 'notify.%' AND actor = ?", "user:"+admin.id).Scan(&n)
	if n < 4 { // add, update, disable, enable
		t.Errorf("%d audit rows of notify.* by the user, want at least 4", n)
	}
}

// A test mail through a fake SMTP server shows as a flash message and in the outbox; an unconfigured service and a
// bad address show the safe error text.
func TestNotificationsTestMail(t *testing.T) {
	w := newWorld(t)
	smtp := newPlainSMTP(t)
	w.g.Notify = notify.New(smtp.cfg(), w.f.DB, log.New(io.Discard, "", 0))
	admin := w.user("olle", "both", "admin")
	b := w.signedIn(admin)
	resp, _ := b.post("/notifications/test", url.Values{"to": {"me@example.com"}}, nil, false)
	loc := resp.Header.Get("Location")
	if resp.StatusCode != 303 {
		t.Fatalf("test mail: %d", resp.StatusCode)
	}
	u, _ := url.Parse(loc)
	if got := u.Query().Get("done"); got != "Test mail sent to me@example.com" {
		t.Errorf("flash: %q", got)
	}
	smtp.mu.Lock()
	got := append([]string(nil), smtp.rcpt...)
	smtp.mu.Unlock()
	if len(got) != 1 || got[0] != "me@example.com" {
		t.Errorf("the fake server got %v", got)
	}
	_, body := b.get("/notifications")
	if !strings.Contains(body, "[MMP] Test mail") || !strings.Contains(body, "me@example.com") || !strings.Contains(body, `tone-ok">Sent<`) {
		t.Errorf("outbox lacks the test mail\n%s", body)
	}
	if auditCount(w, "notify.test") != 1 {
		t.Error("the test mail isn't audited")
	}
	resp, _ = b.post("/notifications/test", url.Values{"to": {"Me <me@example.com>"}}, nil, false)
	u, _ = url.Parse(resp.Header.Get("Location"))
	if d := u.Query().Get("done"); resp.StatusCode != 303 || !strings.Contains(d, "failed") || !strings.Contains(d, "not a valid e-mail address") {
		t.Errorf("bad address: %d %q", resp.StatusCode, d)
	}

	// Unconfigured: the error text says why.
	w.g.Notify = notify.New(&config.Config{}, w.f.DB, log.New(io.Discard, "", 0))
	resp, _ = b.post("/notifications/test", url.Values{"to": {"me@example.com"}}, nil, false)
	u, _ = url.Parse(resp.Header.Get("Location"))
	if d := u.Query().Get("done"); !strings.Contains(d, "failed: not_configured: notify.smtp is not configured") {
		t.Errorf("unconfigured: %q", d)
	}
	// And with no service at all.
	w.g.Notify = nil
	resp, _ = b.post("/notifications/test", url.Values{"to": {"me@example.com"}}, nil, false)
	u, _ = url.Parse(resp.Header.Get("Location"))
	if d := u.Query().Get("done"); !strings.Contains(d, "not_configured") {
		t.Errorf("nil service: %q", d)
	}
	if resp, body := b.get("/notifications"); resp.StatusCode != 200 || !strings.Contains(body, "Not configured") {
		t.Errorf("page without a service: %d", resp.StatusCode)
	}
}

// Hostile notes, addresses, subjects and errors are escaped; the outbox shows state, tries and the last error.
func TestNotificationsEscaping(t *testing.T) {
	w := newWorld(t)
	w.g.Notify = notify.New(&config.Config{}, w.f.DB, log.New(io.Discard, "", 0))
	admin := w.user("olle", "both", "admin")
	b := w.signedIn(admin)
	evil := `<script>alert(1)</script>`
	rid, err := notify.AddRecipient(w.ctx, w.f.DB, "user:x", notify.RecipientInput{Address: "a@example.com", Note: evil, Kinds: []string{"zz_" + "kind"}})
	if err != nil {
		t.Fatal(err)
	}
	w.f.DB.Exec(`INSERT INTO notify_outbox (recipient_id, address, kind, subject, body, alert_ids, severity, state, attempts, next_attempt_at, last_error, created_at)
		VALUES (?, 'a@example.com', 'alerts', ?, 'b', '[]', 'high', 'failed', 3, NULL, ?, NOW(6))`, rid, evil, "connect: "+evil)
	w.f.DB.Exec(`INSERT INTO notify_outbox (recipient_id, address, kind, subject, body, alert_ids, severity, state, attempts, next_attempt_at, created_at)
		VALUES (?, 'a@example.com', 'alerts', 'later', 'b', '[]', 'high', 'queued', 1, NOW(6), NOW(6))`, rid)
	resp, body := b.get("/notifications")
	if resp.StatusCode != 200 || strings.Contains(body, evil) || strings.Count(body, "&lt;script&gt;alert(1)&lt;/script&gt;") < 4 {
		t.Errorf("hostile text not escaped: %d\n%s", resp.StatusCode, body)
	}
	for _, want := range []string{`tone-bad">Failed<`, `tone-info">Queued<`, "<td>3</td>", `value="zz_kind" checked`} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	// A refused hostile address comes back escaped in the form.
	resp, body = b.post("/notifications/recipients", url.Values{"address": {`"><img src=x onerror=alert(1)>@example.com`}}, nil, false)
	if resp.StatusCode != 400 || strings.Contains(body, "<img src=x") {
		t.Errorf("hostile address: %d", resp.StatusCode)
	}
}

// Mail links /alerts#alert-<id> land on the row.
func TestAlertRowAnchors(t *testing.T) {
	w := newWorld(t)
	admin := w.user("olle", "both", "admin")
	b := w.signedIn(admin)
	res, err := w.f.DB.Exec(`INSERT INTO alerts (kind, severity, device_id, object_ref, data, state, created_at) VALUES ('logs_dropped', 'warning', ?, 'logs:1', '{}', 'open', NOW(6))`, w.f.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	_, body := b.get("/alerts")
	if !strings.Contains(body, `<tr id="alert-`+itoa(id)+`">`) {
		t.Errorf("no row anchor alert-%d\n%s", id, body)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// The Patch summary section: the schedule form (defaults, save, refusal with the form kept, audit), the next send
// time, the per-recipient tick in the add and edit forms, and "Send a summary now".
func TestNotificationsSummary(t *testing.T) {
	w := newWorld(t)
	smtp := newPlainSMTP(t)
	w.g.Notify = notify.New(smtp.cfg(), w.f.DB, log.New(io.Discard, "", 0))
	w.g.Now = func() time.Time { return time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC) }
	admin := w.user("olle", "both", "admin")
	b := w.signedIn(admin)

	// Defaults: weekly, Monday 07:00 UTC; the next one is Monday 14 December.
	_, body := b.get("/notifications")
	for _, want := range []string{`<h2 id="summary">Patch summary</h2>`, "weekly on monday at 07:00 UTC", "Monday 2026-12-14 07:00 UTC (07:00 UTC)",
		`<option value="weekly" selected>`, `<option value="monday" selected>`, `name="hour" min="0" max="23" value="7"`, `name="zone" value="UTC"`,
		"Send a summary now", "none yet", "0 enabled with the tick", "<th>Patch summary</th>", `name="summary" value="1"`} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}

	// Save a schedule in a zone: the next time is shown in the zone and in UTC; one audit row per changed option.
	resp, _ := b.post("/notifications/summary", url.Values{"mode": {"daily"}, "weekday": {"monday"}, "hour": {"6"}, "zone": {"Europe/Stockholm"}}, nil, false)
	if resp.StatusCode != 303 {
		t.Fatalf("save: %d", resp.StatusCode)
	}
	_, body = b.get("/notifications")
	for _, want := range []string{"daily at 06:00 Europe/Stockholm", "Friday 2026-12-11 06:00 Europe/Stockholm (05:00 UTC)", `<option value="daily" selected>`, `value="6"`} {
		if !strings.Contains(body, want) {
			t.Errorf("after save, page lacks %q", want)
		}
	}
	var n int
	w.f.DB.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'option.set' AND object_ref LIKE 'summary_%' AND actor = ?", "user:"+admin.id).Scan(&n)
	if n != 3 { // mode, hour, zone (weekday unchanged)
		t.Errorf("%d option.set rows, want 3", n)
	}

	// Refusals are shown on the page with the submitted form; nothing changes.
	for name, f := range map[string]url.Values{
		"mode":    {"mode": {"hourly"}, "weekday": {"monday"}, "hour": {"7"}, "zone": {"UTC"}},
		"weekday": {"mode": {"weekly"}, "weekday": {"someday"}, "hour": {"7"}, "zone": {"UTC"}},
		"hour":    {"mode": {"weekly"}, "weekday": {"monday"}, "hour": {"25"}, "zone": {"UTC"}},
		"hour2":   {"mode": {"weekly"}, "weekday": {"monday"}, "hour": {"x"}, "zone": {"UTC"}},
		"zone":    {"mode": {"weekly"}, "weekday": {"monday"}, "hour": {"7"}, "zone": {`<script>alert(1)</script>`}},
	} {
		resp, body := b.post("/notifications/summary", f, nil, false)
		if resp.StatusCode != 400 || !strings.Contains(body, `<div class="error">`) {
			t.Errorf("%s: %d, no error shown", name, resp.StatusCode)
		}
		if strings.Contains(body, "<script>alert(1)") {
			t.Errorf("%s: the zone was not escaped", name)
		}
	}
	if sc, _ := notify.GetSchedule(w.ctx, w.f.DB); sc.Mode != "daily" || sc.Hour != 6 || sc.Zone != "Europe/Stockholm" {
		t.Errorf("a refused form changed the schedule: %+v", sc)
	}
	if resp, body = b.post("/notifications/summary", url.Values{"mode": {"weekly"}, "weekday": {"monday"}, "hour": {"7"}, "zone": {"Mars/Base"}}, nil, false); !strings.Contains(body, `value="Mars/Base"`) {
		t.Error("the refused zone isn't shown again in the form")
	}
	if resp, _ = b.post("/notifications/summary", url.Values{"mode": {"off"}, "weekday": {"monday"}, "hour": {"6"}, "zone": {"Europe/Stockholm"}}, nil, false); resp.StatusCode != 303 {
		t.Fatalf("off: %d", resp.StatusCode)
	}
	if _, body = b.get("/notifications"); !strings.Contains(body, "none: the schedule is off") {
		t.Error("off shows a next time")
	}

	// The tick: add form and edit form.
	resp, _ = b.post("/notifications/recipients", url.Values{"address": {"ops@example.com"}, "min_severity": {"warning"}, "summary": {"1"}}, nil, false)
	if resp.StatusCode != 303 {
		t.Fatalf("add: %d", resp.StatusCode)
	}
	resp, _ = b.post("/notifications/recipients", url.Values{"address": {"plain@example.com"}, "min_severity": {"warning"}}, nil, false)
	rs, _ := notify.ListRecipients(w.ctx, w.f.DB)
	if len(rs) != 2 {
		t.Fatalf("recipients: %+v", rs)
	}
	byAddr := map[string]notify.Recipient{}
	for _, r := range rs {
		byAddr[r.Address] = r
	}
	if !byAddr["ops@example.com"].Summary || byAddr["plain@example.com"].Summary {
		t.Errorf("ticks: %+v", rs)
	}
	_, body = b.get("/notifications")
	if !strings.Contains(body, `name="summary" value="1" checked`) || !strings.Contains(body, "1 enabled with the tick") {
		t.Error("the edit form doesn't show the tick")
	}
	id := itoa(byAddr["plain@example.com"].ID)
	resp, _ = b.post("/notifications/recipients/"+id, url.Values{"min_severity": {"warning"}, "summary": {"1"}}, nil, false)
	if r, _ := notify.GetRecipient(w.ctx, w.f.DB, byAddr["plain@example.com"].ID); resp.StatusCode != 303 || !r.Summary {
		t.Errorf("edit tick: %d %+v", resp.StatusCode, r)
	}
	resp, _ = b.post("/notifications/recipients/"+id, url.Values{"min_severity": {"warning"}}, nil, false) // unticked box: not sent
	if r, _ := notify.GetRecipient(w.ctx, w.f.DB, byAddr["plain@example.com"].ID); r.Summary {
		t.Error("an unticked box left the tick on")
	}
	var upd int
	w.f.DB.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'notify.recipient.update' AND JSON_EXTRACT(data, '$.value.summary') = true").Scan(&upd)
	if upd != 1 {
		t.Errorf("%d audit rows show the tick turned on", upd)
	}

	// Send now: queued for the ticked recipient (kind summary), audited, shown in the outbox.
	resp, _ = b.post("/notifications/summary/send", nil, nil, false)
	u, _ := url.Parse(resp.Header.Get("Location"))
	if d := u.Query().Get("done"); resp.StatusCode != 303 || !strings.Contains(d, "queued for 1 recipient") {
		t.Errorf("send: %d %q", resp.StatusCode, d)
	}
	ms, _ := notify.ListOutbox(w.ctx, w.f.DB, "", 10)
	if len(ms) != 1 || ms[0].Kind != "summary" || ms[0].Address != "ops@example.com" || !strings.HasPrefix(ms[0].Subject, "[MMP] Patch summary 2026-12-10: ") {
		t.Fatalf("outbox: %+v", ms)
	}
	if auditCount(w, "notify.summary") != 1 {
		t.Error("the send isn't audited")
	}
	_, body = b.get("/notifications")
	if !strings.Contains(body, "[MMP] Patch summary 2026-12-10") {
		t.Error("the outbox doesn't show the summary")
	}
	// Nobody ticked: nothing queued, and it says so. Not configured: it says so.
	b.post("/notifications/recipients/"+itoa(byAddr["ops@example.com"].ID)+"/disable", nil, nil, false)
	resp, _ = b.post("/notifications/summary/send", nil, nil, false)
	u, _ = url.Parse(resp.Header.Get("Location"))
	if d := u.Query().Get("done"); !strings.Contains(d, "No recipient has the patch summary ticked") {
		t.Errorf("nobody: %q", d)
	}
	w.g.Notify = nil
	resp, _ = b.post("/notifications/summary/send", nil, nil, false)
	u, _ = url.Parse(resp.Header.Get("Location"))
	if d := u.Query().Get("done"); resp.StatusCode != 303 || !strings.Contains(d, "not configured") {
		t.Errorf("no service: %d %q", resp.StatusCode, d)
	}
}
