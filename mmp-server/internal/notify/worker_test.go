// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package notify

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"log"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"mmp/server/internal/alerts"
	"mmp/server/internal/config"
	"mmp/server/internal/db"
	"mmp/server/internal/testdb"
)

// syncBuf is a log sink for the logger capture.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

type wenv struct {
	t     *testing.T
	ctx   context.Context
	d     *sql.DB
	f     *fakeSMTP
	svc   *Service
	clock time.Time
	logs  *syncBuf
	n     int
}

func newWenv(t *testing.T) *wenv {
	d, _ := testdb.New(t)
	p := newPKI(t, "mail.example.com")
	f := newFake(t, p)
	f.RequireAuth, f.Mechs = true, []string{"PLAIN"}
	f.Users["ops-relay"] = testPassword
	c := baseCfg(p)
	c.Auth, c.Username, c.PasswordCredential = "password", "ops-relay", "mmp-smtp-password"
	e := &wenv{t: t, ctx: context.Background(), d: d, f: f, clock: time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC), logs: &syncBuf{}}
	e.svc = &Service{DB: d, Cfg: c, GUIURL: "https://mmp.example.com:9443", Transport: transport(f, c), Log: log.New(e.logs, "", 0),
		Now: func() time.Time { return e.clock }}
	return e
}

func (e *wenv) raise(kind, severity, device, text string) {
	e.t.Helper()
	e.n++
	err := db.Tx(e.ctx, e.d, func(tx *sql.Tx) error {
		_, err := alerts.Raise(e.ctx, tx, kind, severity, device, kind+":"+device+":"+time.Now().Format(time.RFC3339Nano)+string(rune('a'+e.n)),
			map[string]any{"text": text})
		return err
	})
	if err != nil {
		e.t.Fatal(err)
	}
}

func (e *wenv) tick() TickResult {
	e.t.Helper()
	r, err := e.svc.Tick(e.ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

func (e *wenv) add(addr, min string, kinds ...string) int64 {
	e.t.Helper()
	id, err := AddRecipient(e.ctx, e.d, "user:alice", RecipientInput{Address: addr, MinSeverity: min, Kinds: kinds})
	if err != nil {
		e.t.Fatal(err)
	}
	return id
}

func (e *wenv) mailsTo(addr string) []fakeMail {
	var out []fakeMail
	for _, m := range e.f.Mails() {
		if m.To == addr {
			out = append(out, m)
		}
	}
	return out
}

// No backlog: alerts raised before the first pass with notify.smtp (or while it was off) are never mailed.
func TestNoBacklog(t *testing.T) {
	e := newWenv(t)
	e.add("ops@example.com", "")
	cfg := e.svc.Cfg
	e.svc.Cfg = nil
	e.raise("scan_too_old", "warning", "dev-1", "old 1")
	e.tick() // off: the baseline follows
	e.raise("scan_too_old", "warning", "dev-2", "old 2")
	e.tick()
	e.svc.Cfg = cfg
	if r := e.tick(); r.Alerts != 0 || r.Enqueued != 0 {
		t.Fatalf("backlog: %s", r)
	}
	e.raise("missing_critical", "critical", "dev-3", "new")
	if r := e.tick(); r.Alerts != 1 || r.Enqueued != 1 || r.Sent != 1 {
		t.Fatalf("new alert: %s", r)
	}
	if m := e.mailsTo("ops@example.com"); len(m) != 1 || !strings.Contains(m[0].Data, "new") || strings.Contains(m[0].Data, "old") {
		t.Fatalf("mails %+v", m)
	}
	// A fresh installation that starts with notify.smtp at once: nothing from before either.
	e2 := newWenv(t)
	e2.add("ops@example.com", "")
	e2.raise("scan_too_old", "warning", "dev-1", "before")
	if r := e2.tick(); r.Alerts != 0 || len(e2.f.Mails()) != 0 {
		t.Fatalf("first start: %s", r)
	}
}

// Several alerts in one pass: one digest per recipient, subject with the count and the highest severity, each alert
// with its kind, severity, device, text, UTC time and link. Once only: the next pass sends nothing.
func TestDigestOnce(t *testing.T) {
	e := newWenv(t)
	e.add("ops@example.com", "")
	e.tick()
	e.raise("scan_too_old", "warning", "dev-1", "WIN-01: last scan 4 days ago")
	e.raise("missing_critical", "critical", "dev-2", "LNX-02: 2 critical security updates missing")
	e.raise("client_update_failed", "error", "", "update failed")
	r := e.tick()
	if r.Alerts != 3 || r.Enqueued != 1 || r.Sent != 1 {
		t.Fatalf("pass: %s", r)
	}
	m := e.mailsTo("ops@example.com")
	if len(m) != 1 {
		t.Fatalf("%d mails", len(m))
	}
	for _, s := range []string{"Subject: [MMP] 3 alerts, highest critical\r\n", "[warning] scan_too_old", "[critical] missing_critical",
		"Device: dev-2", "LNX-02: 2 critical security updates missing", "Raised: 2026-12-10", "UTC (alert #",
		"https://mmp.example.com:9443/alerts#alert-", "From: \"ManageMyPrem\" <mmp@example.com>"} {
		if !strings.Contains(decodeQP(m[0].Data), s) {
			t.Errorf("mail lacks %q:\n%s", s, decodeQP(m[0].Data))
		}
	}
	if r := e.tick(); r.Alerts != 0 || r.Enqueued != 0 || r.Sent != 0 {
		t.Fatalf("second pass: %s", r)
	}
	var left int
	e.d.QueryRow("SELECT COUNT(*) FROM alerts WHERE notified_at IS NULL").Scan(&left)
	if left != 0 {
		t.Fatalf("%d alerts not marked", left)
	}
	out, err := ListOutbox(e.ctx, e.d, "", 10)
	if err != nil || len(out) != 1 || out[0].State != StateSent || out[0].Severity != "critical" || len(out[0].AlertIDs) != 3 || out[0].SentAt == nil ||
		out[0].Attempts != 1 || out[0].RecipientID == nil {
		t.Fatalf("outbox %+v %v", out, err)
	}
	// One alert: the subject names it.
	e.raise("reboot_failed", "warning", "dev-9", "reboot failed")
	e.tick()
	if m := e.mailsTo("ops@example.com"); len(m) != 2 || !strings.Contains(m[1].Data, "Subject: [MMP] warning: reboot_failed on dev-9\r\n") {
		t.Fatalf("single: %+v", m)
	}
}

func decodeQP(s string) string {
	return strings.NewReplacer("=\r\n", "", "=3D", "=").Replace(s)
}

// Filters: min severity and kinds; disabled recipients get nothing; resolved alerts aren't mailed.
func TestFilters(t *testing.T) {
	e := newWenv(t)
	e.add("crit@example.com", "critical")
	e.add("scans@example.com", "warning", "scan_too_old")
	e.add("high@example.com", "high")
	off := e.add("off@example.com", "warning")
	if err := SetRecipientEnabled(e.ctx, e.d, "user:alice", off, false); err != nil {
		t.Fatal(err)
	}
	e.tick()
	e.raise("scan_too_old", "warning", "dev-1", "t1")
	e.raise("approver_key_clone_suspected", "high", "", "t2")
	e.raise("missing_critical", "critical", "dev-2", "t3")
	e.raise("odd_kind", "mystery", "", "t4") // unknown severity: counts as error
	e.raise("enrollment_failures", "warning", "", "t5")
	e.d.Exec("UPDATE alerts SET state = 'resolved' WHERE kind = 'enrollment_failures'")
	e.raise("scan_too_old", "warning", "dev-3", "t6")
	e.d.Exec("UPDATE alerts SET state = 'resolved' WHERE kind = 'scan_too_old' AND device_id = 'dev-3'")
	if r := e.tick(); r.Alerts != 6 || r.Enqueued != 3 {
		t.Fatalf("pass %s", r)
	}
	has := func(addr string, want ...string) {
		t.Helper()
		m := e.mailsTo(addr)
		if len(m) != 1 {
			t.Fatalf("%s: %d mails", addr, len(m))
		}
		got := map[string]bool{}
		for _, x := range []string{"t1", "t2", "t3", "t4", "t5", "t6"} {
			got[x] = strings.Contains(m[0].Data, "  "+x+"\r\n")
		}
		for x, ok := range got {
			if ok != contains(want, x) {
				t.Errorf("%s: %s present %v, want %v", addr, x, ok, !ok)
			}
		}
	}
	has("crit@example.com", "t3")
	has("scans@example.com", "t1")
	has("high@example.com", "t2", "t3")
	if len(e.mailsTo("off@example.com")) != 0 {
		t.Error("disabled recipient got mail")
	}
}

// Retries with backoff 1, 5, 15, 60 minutes; given up after five attempts with one notify_failed alert for any
// number of failed mails; a dead server costs one connection per pass; the next good mail resolves the alert.
func TestRetryGiveUp(t *testing.T) {
	e := newWenv(t)
	e.add("ops@example.com", "")
	e.add("dev@example.com", "")
	e.tick()
	e.raise("scan_too_old", "warning", "dev-1", "t1")
	e.f.Users["ops-relay"] = "changed" // auth fails: not this mail's fault
	r := e.tick()
	if r.Enqueued != 2 || r.Retried != 2 || r.Sent != 0 {
		t.Fatalf("first: %s", r)
	}
	if e.f.conns != 1 {
		t.Fatalf("%d connections, want 1 (the pass stops at a server failure)", e.f.conns)
	}
	steps := []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour}
	for i, st := range steps {
		e.clock = e.clock.Add(st - time.Second)
		if r := e.tick(); r.Retried+r.Failed != 0 {
			t.Fatalf("step %d: tried early: %s", i, r)
		}
		e.clock = e.clock.Add(time.Second)
		r := e.tick()
		if i < 3 && r.Retried != 2 || i == 3 && r.Failed != 2 {
			t.Fatalf("step %d: %s", i, r)
		}
	}
	out, _ := ListOutbox(e.ctx, e.d, StateFailed, 10)
	if len(out) != 2 || out[0].Attempts != MaxAttempts || !strings.HasPrefix(out[0].LastError, "auth_failed: ") {
		t.Fatalf("failed: %+v", out)
	}
	var n int
	e.d.QueryRow("SELECT COUNT(*) FROM alerts WHERE kind = 'notify_failed' AND state = 'open'").Scan(&n)
	if n != 1 {
		t.Fatalf("%d notify_failed alerts", n)
	}
	// The notify_failed alert itself is mailed (and fails); still one alert.
	e.f.Users["ops-relay"] = "another"
	for i := 0; i < 8; i++ {
		e.tick()
		e.clock = e.clock.Add(time.Hour)
	}
	e.d.QueryRow("SELECT COUNT(*) FROM alerts WHERE kind = 'notify_failed'").Scan(&n)
	if n != 1 {
		t.Fatalf("%d notify_failed alerts after more failures", n)
	}
	// The server works again: the next mail to the address resolves the alert.
	e.f.Users["ops-relay"] = testPassword
	e.raise("reboot_failed", "warning", "dev-2", "t2")
	e.tick()
	var state string
	e.d.QueryRow("SELECT state FROM alerts WHERE kind = 'notify_failed'").Scan(&state)
	if state != "resolved" {
		t.Fatalf("notify_failed %s", state)
	}
	// Permanent: a 550 recipient is given up at once, the other recipient's mail goes.
	e.f.RejectRcpt["dev@example.com"] = "550 5.1.1 no such user"
	e.raise("reboot_failed", "warning", "dev-3", "t3")
	if r := e.tick(); r.Failed != 1 || r.Sent != 1 {
		t.Fatalf("permanent: %s", r)
	}
	e.d.QueryRow("SELECT COUNT(*) FROM alerts WHERE kind = 'notify_failed' AND state = 'open'").Scan(&n)
	if n != 1 {
		t.Fatalf("%d open notify_failed after the 550", n)
	}
}

// Recipients: validation, audit rows with old and new values, no duplicates.
func TestRecipients(t *testing.T) {
	e := newWenv(t)
	id := e.add("ops@example.com", "high", "scan_too_old", "missing_critical", "scan_too_old")
	for _, bad := range []RecipientInput{{Address: "Ops <ops2@example.com>"}, {Address: "x@example.com\r\nBcc: y@example.com"},
		{Address: "ok@example.com", MinSeverity: "info"}, {Address: "ok@example.com", Kinds: []string{"Bad-Kind"}},
		{Address: "ok@example.com", Note: "a\nb"}, {Address: "ops@example.com"}} {
		if _, err := AddRecipient(e.ctx, e.d, "user:alice", bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	r, err := GetRecipient(e.ctx, e.d, id)
	if err != nil || r.MinSeverity != "high" || strings.Join(r.Kinds, ",") != "missing_critical,scan_too_old" || !r.Enabled || r.CreatedBy != "user:alice" {
		t.Fatalf("%+v %v", r, err)
	}
	if err := UpdateRecipient(e.ctx, e.d, "user:bob", id, RecipientInput{MinSeverity: "critical", Note: "on call"}); err != nil {
		t.Fatal(err)
	}
	if err := UpdateRecipient(e.ctx, e.d, "user:bob", id, RecipientInput{MinSeverity: "critical", Note: "on call"}); err != nil { // no change
		t.Fatal(err)
	}
	if err := SetRecipientEnabled(e.ctx, e.d, "user:bob", id, false); err != nil {
		t.Fatal(err)
	}
	if err := UpdateRecipient(e.ctx, e.d, "user:bob", 999, RecipientInput{}); err != ErrNoRecip {
		t.Errorf("missing: %v", err)
	}
	rs, _ := ListRecipients(e.ctx, e.d)
	if len(rs) != 1 || rs[0].Enabled || rs[0].UpdatedBy != "user:bob" || len(rs[0].Kinds) != 0 || rs[0].Note != "on call" {
		t.Fatalf("list %+v", rs)
	}
	rows, _ := e.d.Query("SELECT actor, action, object_ref, data FROM audit_log WHERE action LIKE 'notify.%' ORDER BY seq")
	var got []string
	for rows.Next() {
		var a, ac, ref, data string
		rows.Scan(&a, &ac, &ref, &data)
		got = append(got, a+" "+ac+" "+ref+" "+data)
	}
	rows.Close()
	if len(got) != 3 || !strings.Contains(got[0], `user:alice notify.recipient.add notify_recipient:`) ||
		!strings.Contains(got[1], `"old":{"address":"ops@example.com","enabled":true,"kinds":["missing_critical","scan_too_old"],"min_severity":"high","note":"","summary":false}`) ||
		!strings.Contains(got[1], `"value":{"address":"ops@example.com","enabled":true,"kinds":[],"min_severity":"critical","note":"on call","summary":false}`) ||
		!strings.Contains(got[2], `"enabled":false`) {
		t.Fatalf("audit:\n%s", strings.Join(got, "\n"))
	}
}

// SendTest: sent at once through the transport, recorded and audited; failures return a safe error; nothing of a
// secret reaches the logs, the outbox, the audit log or the alerts.
func TestSendTestAndSecrets(t *testing.T) {
	e := newWenv(t)
	if err := e.svc.SendTest(e.ctx, "user:alice", "ops@example.com"); err != nil {
		t.Fatal(err)
	}
	if m := e.mailsTo("ops@example.com"); len(m) != 1 || !strings.Contains(m[0].Data, "Subject: [MMP] Test mail") {
		t.Fatalf("%+v", m)
	}
	if err := e.svc.SendTest(e.ctx, "user:alice", "Ops <ops@example.com>"); err != ErrAddress {
		t.Errorf("bad address: %v", err)
	}
	e.f.Users["ops-relay"] = "x"
	e.f.EchoSecretOnFail = true
	err := e.svc.SendTest(e.ctx, "user:alice", "ops@example.com")
	wantCode(t, err, CodeAuth)
	noSecret(t, "SendTest error", err.Error())
	// The worker path fails too and gives up: notify_failed carries the error.
	e.add("ops@example.com", "")
	e.tick()
	e.raise("scan_too_old", "warning", "dev-1", "t1")
	for i := 0; i < MaxAttempts; i++ {
		e.tick()
		e.clock = e.clock.Add(2 * time.Hour)
	}
	// OAuth2 failures too.
	ts := newTokenServer(t, 3600)
	ts.status = 401
	c := *e.svc.Cfg
	c.Auth, c.Username, c.PasswordCredential = "oauth2", "mmp@example.com", ""
	c.OAuth2 = &config.SMTPOAuth2{TokenURL: ts.URL, ClientID: "app", ClientSecretCredential: "mmp-smtp-oauth2", ClientAuth: "post"}
	e.svc.Cfg, e.svc.Transport = &c, transport(e.f, &c)
	e.svc.Transport.Tokens.HTTP = ts.Client()
	err = e.svc.SendTest(e.ctx, "user:alice", "ops@example.com")
	wantCode(t, err, CodeToken)
	noSecret(t, "SendTest error", err.Error())

	var dump []string
	for _, q := range []string{"SELECT COALESCE(last_error, '') FROM notify_outbox", "SELECT data FROM audit_log", "SELECT data FROM alerts",
		"SELECT body FROM notify_outbox"} {
		rows, err := e.d.Query(q)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var s string
			rows.Scan(&s)
			dump = append(dump, s)
		}
		rows.Close()
	}
	all := strings.Join(dump, "\n") + "\n" + e.logs.String()
	noSecret(t, "database and logs", all)
	if !strings.Contains(all, "auth_failed") || !strings.Contains(all, "token") {
		t.Errorf("errors not recorded:\n%s", all)
	}
	var tests int
	e.d.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'notify.test'").Scan(&tests)
	if tests != 3 {
		t.Errorf("%d notify.test audit rows", tests)
	}
	out, _ := ListOutbox(e.ctx, e.d, "", 100)
	var kinds []string
	for _, m := range out {
		if m.Kind == "test" {
			kinds = append(kinds, m.State)
		}
	}
	if strings.Join(kinds, ",") != "failed,failed,sent" {
		t.Errorf("test mails %v", kinds)
	}
	b, _ := json.Marshal(e.svc.Status())
	noSecret(t, "status", string(b))
	if !strings.Contains(string(b), `"auth":"oauth2"`) {
		t.Errorf("status %s", b)
	}
	if (&Service{}).Status().Configured {
		t.Error("unconfigured status")
	}
}

// PruneOutbox: sent after 30 days, failed after 90, queued never.
func TestPruneOutbox(t *testing.T) {
	e := newWenv(t)
	now := time.Now().UTC()
	for _, x := range []struct {
		state string
		age   time.Duration
	}{{"sent", 31 * 24 * time.Hour}, {"sent", 29 * 24 * time.Hour}, {"failed", 31 * 24 * time.Hour}, {"failed", 91 * 24 * time.Hour},
		{"queued", 200 * 24 * time.Hour}} {
		if _, err := e.d.Exec(`INSERT INTO notify_outbox (address, kind, subject, body, alert_ids, state, created_at) VALUES ('ops@example.com', 'alerts', 's', 'b', '[]', ?, ?)`,
			x.state, now.Add(-x.age)); err != nil {
			t.Fatal(err)
		}
	}
	n, err := PruneOutbox(e.ctx, e.d, now, 100)
	if os.Getenv("MMP_TEST_GRANTS") == "1" { // e.d is the run-time account: it may not delete (the retention account's grant is in internal/db)
		if err == nil {
			t.Fatal("run-time account pruned the outbox")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	var left []string
	rows, _ := e.d.Query("SELECT state FROM notify_outbox ORDER BY mail_id")
	for rows.Next() {
		var s string
		rows.Scan(&s)
		left = append(left, s)
	}
	rows.Close()
	if n != 2 || strings.Join(left, ",") != "sent,failed,queued" {
		t.Fatalf("pruned %d, left %v", n, left)
	}
}
