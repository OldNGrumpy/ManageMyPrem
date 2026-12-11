// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package notify

import (
	"encoding/json"
	"fmt"
	"net/mail"
	"strings"
	"testing"
	"time"
)

// seedFleet writes a small fleet straight into the patch tables (the clock of e is 2026-12-10 09:00 UTC, a Thursday):
//
//	WIN-01   missing critical (2 critical, 3 security, 1 non-security)
//	WIN-02   missing security (1), restart pending
//	LNX-01   fully patched
//	LNX-02   scan 5 days old: scan too old
//	LNX-03   never scanned
//	LNX-04   restart pending only
//	LNX-05   security status unknown (apt without advisories)
//
// A week earlier (2 Dec... 3 Dec) only WIN-01 missed security updates, one critical.
func (e *wenv) seedFleet() {
	e.t.Helper()
	now := e.clock.Unix()
	exec := func(q string, a ...any) {
		e.t.Helper()
		if _, err := e.d.Exec(q, a...); err != nil {
			e.t.Fatalf("%s: %v", q, err)
		}
	}
	dev := func(id, host, family string) {
		exec(`INSERT INTO devices (device_id, state, executor_key_id, executor_alg, executor_pub, os_family, hostname_reported)
			VALUES (?, 'active', ?, 'ed25519', 'k', ?, ?)`, id, "key-"+id, family, host)
	}
	scan := func(id, kind string, at int64, crit, sec, other any, total int, secKnown any) {
		exec(`INSERT INTO device_scan (device_id, kind, scanned_at, received_at, n_critical, n_security, n_other, n_total, exact, security_known, changed_since)
			VALUES (?, ?, ?, NOW(6), ?, ?, ?, ?, 1, ?, NULL)`, id, kind, at, crit, sec, other, total, secKnown)
	}
	osrow := func(id string, reboot bool) {
		exec(`INSERT INTO device_os (device_id, inventory_seq, collected_at, family, reboot_pending) VALUES (?, 1, ?, 'x', ?)`, id, now-100, reboot)
	}
	for i, h := range []string{"WIN-01", "WIN-02", "LNX-01", "LNX-02", "LNX-03", "LNX-04", "LNX-05"} {
		fam := "ubuntu"
		if strings.HasPrefix(h, "WIN") {
			fam = "windows"
		}
		dev(fmt.Sprintf("00000000-0000-4000-8000-00000000000%d", i+1), h, fam)
	}
	id := func(i int) string { return fmt.Sprintf("00000000-0000-4000-8000-00000000000%d", i) }
	scan(id(1), "wua", now-3600, 2, 3, 1, 6, nil)
	scan(id(2), "wua", now-7200, 0, 1, 0, 1, nil)
	scan(id(3), "pkg", now-10800, nil, 0, 2, 2, 1)
	scan(id(4), "pkg", now-5*86400, nil, 4, 0, 4, 1)
	scan(id(6), "pkg", now-3600, nil, 0, 0, 0, 1)
	scan(id(7), "pkg", now-3600, nil, nil, 3, 3, 0)
	osrow(id(2), true)
	osrow(id(6), true)
	// What the scans list as missing.
	wu := func(dev string, ord int, uid, kb, title, sev string) {
		exec(`INSERT INTO device_missing (device_id, ord, kind, update_id, kb, title, severity, categories, size, reboot)
			VALUES (?, ?, 'wua', ?, ?, ?, ?, '["Security Updates"]', 1, 'may')`, dev, ord, uid, kb, title, sev)
	}
	wu(id(1), 0, "00000001-0000-4000-8000-000000000000", "KB5000001", "2026-12 Cumulative Update", "Critical")
	wu(id(1), 1, "00000002-0000-4000-8000-000000000000", "KB5000002", ".NET Security Update", "Important")
	wu(id(2), 0, "00000001-0000-4000-8000-000000000000", "KB5000001", "2026-12 Cumulative Update", "Critical")
	wu(id(4), 0, "00000001-0000-4000-8000-000000000000", "KB5000001", "2026-12 Cumulative Update", "Critical") // too old: not counted
	exec(`INSERT INTO device_missing (device_id, ord, kind, name, from_version, to_version, security) VALUES (?, 1, 'pkg', 'openssl', '3.0.1', '3.0.2', 1)`, id(4))
	exec(`INSERT INTO device_missing (device_id, ord, kind, name, from_version, to_version, security) VALUES (?, 0, 'pkg', 'openssl', '3.0.1', '3.0.2', 1)`, id(6))
	exec(`INSERT INTO device_missing (device_id, ord, kind, name, from_version, to_version, security) VALUES (?, 1, 'pkg', 'tzdata', '2026a', '2026b', 0)`, id(6))
	// patch_daily: the week before and today.
	day := func(dev string, d time.Time, crit, sec, other int) {
		exec(`INSERT INTO patch_daily (day, device_id, kind, n_critical, n_security, n_other, n_total, exact, scanned_at) VALUES (?, ?, 'wua', ?, ?, ?, ?, 1, ?)`,
			d.Format(time.DateOnly), dev, crit, sec, other, crit+sec+other, d.Unix()+3600)
	}
	then := e.clock.Add(-7 * 24 * time.Hour).Truncate(24 * time.Hour)
	today := e.clock.Truncate(24 * time.Hour)
	day(id(1), then, 1, 0, 0)
	day(id(2), then, 0, 0, 0)
	day(id(3), then, 0, 0, 2)
	day(id(1), today, 2, 3, 1)
	day(id(2), today, 0, 1, 0)
	day(id(3), today, 0, 0, 2)
	// Alerts: two open, one acknowledged, one resolved; two raised in the period.
	al := func(kind, sev, state string, created time.Time) {
		exec(`INSERT INTO alerts (kind, severity, device_id, object_ref, data, state, created_at) VALUES (?, ?, NULL, ?, '{}', ?, ?)`,
			kind, sev, kind+created.String(), state, created)
	}
	al("missing_critical", "critical", "open", e.clock.Add(-26*time.Hour))
	al("scan_too_old", "warning", "open", e.clock.Add(-10*24*time.Hour))
	al("reboot_outstanding", "high", "acknowledged", e.clock.Add(-30*24*time.Hour))
	al("client_update_failed", "error", "resolved", e.clock.Add(-2*time.Hour))
	al("logs_dropped", "warning", "open", e.clock.Add(-3*time.Hour))
	// Software changes seen in the period (device clock, Unix seconds) and one before it.
	sw := func(dev, kind, name, ch, from, to string, seen int64) {
		exec(`INSERT INTO software_changes (device_id, kind, name, arch, change_kind, from_version, to_version, seen_at, prev_seen_at, inventory_seq)
			VALUES (?, ?, ?, 'x', ?, NULLIF(?, ''), NULLIF(?, ''), ?, ?, 2)`, dev, kind, name, ch, from, to, seen, seen-600)
	}
	sw(id(1), "program", "Contoso Editor", "upgraded", "4.1", "4.2", now-3600)
	sw(id(3), "pkg", "bash", "upgraded", "5.2-1", "5.2-2", now-7200)
	sw(id(3), "pkg", "htop", "installed", "", "3.3", now-8000)
	sw(id(6), "pkg", "oldtool", "removed", "1.0", "", now-9000)
	sw(id(1), "program", "Ancient Tool", "installed", "", "1.0", now-20*86400)
}

// tickSummary advances the clock to at and runs one pass.
func (e *wenv) tickAt(at time.Time) TickResult {
	e.t.Helper()
	e.clock = at
	return e.tick()
}

func (e *wenv) summaryMails() []Mail {
	e.t.Helper()
	ms, err := ListOutbox(e.ctx, e.d, "", 1000)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []Mail
	for _, m := range ms {
		if m.Kind == "summary" {
			out = append(out, m)
		}
	}
	return out
}

func (e *wenv) tick1(addr string, summary bool) int64 {
	e.t.Helper()
	id, err := AddRecipient(e.ctx, e.d, "user:alice", RecipientInput{Address: addr, Summary: summary})
	if err != nil {
		e.t.Fatal(err)
	}
	return id
}

func utc(y int, m time.Month, d, h, mi int) time.Time {
	return time.Date(y, m, d, h, mi, 0, 0, time.UTC)
}

// The content of the mail for the fixture fleet: the numbers are the Overview's (patchstate.TotalsOf, NeedsAttention
// and Widespread are what the page uses too), the lists are in the documented order.
func TestSummaryContent(t *testing.T) {
	e := newWenv(t)
	e.seedFleet()
	m, err := e.svc.BuildSummary(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if m.Subject != "[MMP] Patch summary 2026-12-10: 6 of 7 devices need attention" || m.Attention != 6 || m.Devices != 7 {
		t.Errorf("subject %q", m.Subject)
	}
	for _, want := range []string{
		"DEVICES (7 active)",
		"Fully patched               1 of 7",
		"Missing security updates    2  (1 of them missing critical security)",
		"Restart pending             2\n",
		"Scan too old (over 3 days)  1\n",
		"Security status unknown     1\n",
		"Never scanned               1\n",
		"CHANGE SINCE 2026-12-03",
		"Devices missing security updates: 1 then, 2 now (+1)",
		"critical security: 1 then, 1 now (no change)",
		"NEEDS ATTENTION (6 of 7 devices, worst first)",
		"LNX-03  never scanned     -",
		"WIN-01  missing critical  2 critical security, 3 security, 1 non-security  2026-12-10 08:00",
		"MOST WIDESPREAD MISSING SECURITY UPDATES",
		"2 of 7   KB5000001 2026-12 Cumulative Update (Critical)",
		"1 of 7   openssl 3.0.1 → 3.0.2",
		"Open alerts: 4 (1 critical, 1 high, 2 warning)",
		"Raised in the period: 3",
		"1 installed, 2 upgraded, 1 removed",
		"WIN-01  Contoso Editor  upgraded   4.1 → 4.2",
		"LNX-01  htop            installed  - → 3.3",
		"Overview: https://mmp.example.com:9443/",
	} {
		if !strings.Contains(m.Body, want) {
			t.Errorf("body lacks %q", want)
		}
	}
	// The order: never scanned, too old, critical, security, restart, unknown (patchstate.Statuses).
	last := -1
	for _, h := range []string{"LNX-03", "LNX-02", "WIN-01", "WIN-02", "LNX-04", "LNX-05"} {
		i := strings.Index(m.Body[strings.Index(m.Body, "NEEDS ATTENTION"):], h)
		if i <= last {
			t.Errorf("%s out of order", h)
		}
		last = i
	}
	// The scan that is too old is not in the widespread counts: KB5000001 is missed by WIN-01 and WIN-02 only.
	if strings.Contains(m.Body, "3 of 7") {
		t.Error("a device with a scan that is too old was counted as missing an update")
	}
	if strings.Contains(m.Body, "Ancient Tool") {
		t.Error("a change from before the period is listed")
	}
	for _, l := range strings.Split(m.Body, "\n") {
		if len(l) > 110 {
			t.Errorf("line too long (%d): %q", len(l), l)
		}
	}
	// A daily schedule looks back a day: the change section needs a scan a day ago, and the week-old change is gone.
	if err := SetSchedule(e.ctx, e.d, "user:alice", e.clock, Schedule{Mode: ModeDaily, Weekday: "monday", Hour: 7, Zone: "UTC"}); err != nil {
		t.Fatal(err)
	}
	m, _ = e.svc.BuildSummary(e.ctx)
	if strings.Contains(m.Body, "CHANGE SINCE") || !strings.Contains(m.Body, "covering the time since 2026-12-09 09:00 UTC") {
		t.Errorf("daily period:\n%s", m.Body)
	}
}

// Over the list limits the mail says "and N more"; counts still cover everything.
func TestSummaryTruncation(t *testing.T) {
	e := newWenv(t)
	now := e.clock.Unix()
	for i := 1; i <= 25; i++ {
		id := fmt.Sprintf("10000000-0000-4000-8000-%012d", i)
		e.d.Exec(`INSERT INTO devices (device_id, state, executor_key_id, executor_alg, executor_pub, os_family, hostname_reported) VALUES (?, 'active', ?, 'ed25519', 'k', 'ubuntu', ?)`,
			id, "k"+id, fmt.Sprintf("host-%02d", i))
		e.d.Exec(`INSERT INTO device_scan (device_id, kind, scanned_at, received_at, n_critical, n_security, n_other, n_total, exact, security_known) VALUES (?, 'pkg', ?, NOW(6), NULL, 1, 0, 1, 1, 1)`, id, now-60)
		// Each device misses its own package plus one shared by all.
		e.d.Exec(`INSERT INTO device_missing (device_id, ord, kind, name, from_version, to_version, security) VALUES (?, 0, 'pkg', ?, '1', '2', 1)`, id, fmt.Sprintf("pkg%02d", i))
		e.d.Exec(`INSERT INTO device_missing (device_id, ord, kind, name, from_version, to_version, security) VALUES (?, 1, 'pkg', 'shared', '1', '2', 1)`, id)
		e.d.Exec(`INSERT INTO software_changes (device_id, kind, name, arch, change_kind, from_version, to_version, seen_at, prev_seen_at, inventory_seq) VALUES (?, 'pkg', ?, 'x', 'installed', NULL, '1', ?, 1, 2)`,
			id, fmt.Sprintf("sw%02d", i), now-100-int64(i))
	}
	m, err := e.svc.BuildSummary(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if m.Subject != "[MMP] Patch summary 2026-12-10: 25 of 25 devices need attention" {
		t.Errorf("subject %q", m.Subject)
	}
	for _, want := range []string{"NEEDS ATTENTION (25 of 25 devices, worst first)",
		"... and 5 more\n", "1 of 25   pkg", "25 installed", "Missing security updates    25", "25 of 25  shared"} {
		if !strings.Contains(m.Body, want) {
			t.Errorf("body lacks %q\n%s", want, m.Body)
		}
	}
	// 25 hosts: 20 listed in the attention table, 20 software lines; 26 widespread updates: 10 listed, 16 more.
	if n := strings.Count(m.Body, "host-"); n != 20+20 {
		t.Errorf("%d host lines, want 20 attention + 20 software", n)
	}
	if !strings.Contains(m.Body, "... and 16 more") {
		t.Errorf("widespread truncation line missing\n%s", m.Body)
	}
	if strings.Count(m.Body, "... and 5 more") != 2 {
		t.Error("the attention and software lists should both say 5 more")
	}
	// No devices at all.
	e2 := newWenv(t)
	m2, _ := e2.svc.BuildSummary(e2.ctx)
	if m2.Subject != "[MMP] Patch summary 2026-12-10: no devices" || !strings.Contains(m2.Body, "No active devices.") {
		t.Errorf("empty fleet: %q", m2.Subject)
	}
	// Everything fine: the subject says so.
	e3 := newWenv(t)
	e3.d.Exec(`INSERT INTO devices (device_id, state, executor_key_id, executor_alg, executor_pub, os_family, hostname_reported) VALUES ('d1', 'active', 'k', 'ed25519', 'k', 'ubuntu', 'ok-host')`)
	e3.d.Exec(`INSERT INTO device_scan (device_id, kind, scanned_at, received_at, n_security, n_other, n_total, exact, security_known) VALUES ('d1', 'pkg', ?, NOW(6), 0, 0, 0, 1, 1)`, e3.clock.Unix()-60)
	if m3, _ := e3.svc.BuildSummary(e3.ctx); m3.Subject != "[MMP] Patch summary 2026-12-10: all 1 devices fully patched" || strings.Contains(m3.Body, "NEEDS ATTENTION") {
		t.Errorf("all patched: %q", m3.Subject)
	}
}

// Host names, update titles and software names are device text. The subject is server-made (a date and numbers), the
// body has them on one line each, and nothing in them can start a header of the mail on the wire.
func TestSummaryHostileText(t *testing.T) {
	e := newWenv(t)
	evil := "x\r\nBcc: attacker@example.com\r\nSubject: pwned"
	now := e.clock.Unix()
	e.d.Exec(`INSERT INTO devices (device_id, state, executor_key_id, executor_alg, executor_pub, os_family, hostname_reported) VALUES ('d1', 'active', 'k', 'ed25519', 'k', 'windows', ?)`, evil)
	e.d.Exec(`INSERT INTO device_scan (device_id, kind, scanned_at, received_at, n_critical, n_security, n_other, n_total, exact) VALUES ('d1', 'wua', ?, NOW(6), 1, 0, 0, 1, 1)`, now-60)
	e.d.Exec(`INSERT INTO device_missing (device_id, ord, kind, update_id, kb, title, severity, categories, size, reboot) VALUES ('d1', 0, 'wua', 'u1', 'KB1', ?, 'Critical', '[]', 1, 'may')`, evil)
	e.d.Exec(`INSERT INTO software_changes (device_id, kind, name, arch, change_kind, from_version, to_version, seen_at, prev_seen_at, inventory_seq) VALUES ('d1', 'program', ?, 'x', 'installed', NULL, ?, ?, 1, 2)`, evil, evil, now-5)
	e.tick1("ops@example.com", true)
	m, err := e.svc.BuildSummary(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if m.Subject != "[MMP] Patch summary 2026-12-10: 1 of 1 devices need attention" {
		t.Errorf("subject %q", m.Subject)
	}
	for _, l := range strings.Split(m.Body, "\n") {
		if strings.HasPrefix(l, "Bcc:") || strings.HasPrefix(l, "Subject:") || strings.ContainsAny(l, "\r\x00") {
			t.Errorf("device text started a line: %q", l)
		}
	}
	raw, err := Message{From: "mmp@example.com", To: "ops@example.com", Subject: m.Subject, Body: m.Body}.Bytes(e.clock)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := mail.ReadMessage(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if msg.Header.Get("Bcc") != "" || msg.Header.Get("Subject") != m.Subject || len(msg.Header["Subject"]) != 1 {
		t.Errorf("headers: %v", msg.Header)
	}
	// And through the outbox and the worker.
	e.tick() // first pass: marks the slot
	if n, err := e.svc.SendSummary(e.ctx, "user:alice", ""); err != nil || n != 1 {
		t.Fatalf("send: %d %v", n, err)
	}
	if r := e.tick(); r.Sent != 1 {
		t.Fatalf("pass: %s", r)
	}
	ms := e.mailsTo("ops@example.com")
	if len(ms) != 1 || strings.Contains(ms[0].Data, "\r\nBcc:") {
		t.Errorf("wire: %+v", ms)
	}
}

// The slots: weekly and daily, in a zone, across clock changes; Latest, Next and Due agree.
func TestSlots(t *testing.T) {
	week := DefaultSchedule // weekly monday 07:00 UTC
	at := func(sc Schedule, now time.Time) (time.Time, time.Time) {
		l, _ := sc.Latest(now)
		n, _ := sc.Next(now)
		return l, n
	}
	l, n := at(week, utc(2026, 12, 10, 9, 0)) // Thursday
	if !l.Equal(utc(2026, 12, 7, 7, 0)) || !n.Equal(utc(2026, 12, 14, 7, 0)) {
		t.Errorf("weekly: %v %v", l, n)
	}
	l, n = at(week, utc(2026, 12, 14, 7, 0)) // exactly the slot: it is the latest, and Next is a week on
	if !l.Equal(utc(2026, 12, 14, 7, 0)) || !n.Equal(utc(2026, 12, 21, 7, 0)) {
		t.Errorf("on the slot: %v %v", l, n)
	}
	l, n = at(week, utc(2026, 12, 14, 6, 59))
	if !l.Equal(utc(2026, 12, 7, 7, 0)) || !n.Equal(utc(2026, 12, 14, 7, 0)) {
		t.Errorf("a minute before: %v %v", l, n)
	}
	if _, ok := (Schedule{Mode: ModeOff, Weekday: "monday", Zone: "UTC"}).Next(utc(2026, 12, 10, 9, 0)); ok {
		t.Error("off has a next slot")
	}
	// A zone: Monday 07:00 in Stockholm is 06:00 UTC in winter and 05:00 in summer.
	sthlm := Schedule{Mode: ModeWeekly, Weekday: "monday", Hour: 7, Zone: "Europe/Stockholm"}
	if _, n = at(sthlm, utc(2026, 12, 10, 9, 0)); !n.Equal(utc(2026, 12, 14, 6, 0)) {
		t.Errorf("stockholm winter: %v", n)
	}
	if _, n = at(sthlm, utc(2026, 7, 1, 9, 0)); !n.Equal(utc(2026, 7, 6, 5, 0)) {
		t.Errorf("stockholm summer: %v", n)
	}
	// The local day differs from the UTC day: Sunday 23:30 UTC is Monday 00:30 in Stockholm (winter), so the Monday
	// slot of that day is still ahead and the last one a week back.
	if l, n = at(sthlm, utc(2026, 12, 13, 23, 30)); !l.Equal(utc(2026, 12, 7, 6, 0)) || !n.Equal(utc(2026, 12, 14, 6, 0)) {
		t.Errorf("zone day: %v %v", l, n)
	}
	// Sydney is ahead of UTC: Monday 07:00 there is Sunday 20:00 UTC.
	syd := Schedule{Mode: ModeWeekly, Weekday: "monday", Hour: 7, Zone: "Australia/Sydney"}
	if _, n = at(syd, utc(2026, 12, 10, 9, 0)); !n.Equal(utc(2026, 12, 13, 20, 0)) {
		t.Errorf("sydney: %v", n)
	}
	// Check(): bad values.
	for _, sc := range []Schedule{{Mode: "hourly", Weekday: "monday", Zone: "UTC"}, {Mode: "daily", Weekday: "funday", Zone: "UTC"}, {Mode: "daily", Weekday: "monday", Hour: 24, Zone: "UTC"},
		{Mode: "daily", Weekday: "monday", Hour: -1, Zone: "UTC"}, {Mode: "daily", Weekday: "monday", Zone: "Mars/Olympus"}, {Mode: "daily", Weekday: "monday", Zone: ""},
		{Mode: "daily", Weekday: "monday", Zone: "Local"}, {Mode: "daily", Weekday: "monday", Zone: "../etc/passwd"}} {
		if sc.Check() == nil {
			t.Errorf("accepted %+v", sc)
		}
	}
}

// Walking the clock minute by minute through the clock changes of 2026 (Europe/Stockholm: 29 March forward, 25 October
// back), with the worker's rule (Due, then remember the slot): one send per slot, never two, and slots 23 to 25 hours
// apart for a daily schedule, even when the hour is the one that is skipped or repeated.
func TestSlotsAcrossClockChanges(t *testing.T) {
	for _, hour := range []int{1, 2, 3, 7} {
		for _, span := range []struct{ from, to time.Time }{{utc(2026, 3, 26, 0, 0), utc(2026, 4, 3, 0, 0)}, {utc(2026, 10, 22, 0, 0), utc(2026, 10, 30, 0, 0)}} {
			sc := Schedule{Mode: ModeDaily, Weekday: "monday", Hour: hour, Zone: "Europe/Stockholm"}
			var last time.Time
			var sent []time.Time
			for now := span.from; now.Before(span.to); now = now.Add(time.Minute) {
				if slot, ok := sc.Due(now, last); ok {
					sent = append(sent, slot)
					last = slot
				}
			}
			if len(sent) < 7 || len(sent) > 9 {
				t.Errorf("hour %d %v: %d sends", hour, span.from, len(sent))
			}
			loc := sc.loc()
			days := map[string]bool{}
			for i, s := range sent {
				if d := s.In(loc).Format(time.DateOnly); days[d] {
					t.Errorf("hour %d: two sends for %s", hour, d)
				} else {
					days[d] = true
				}
				if i > 0 {
					if gap := s.Sub(sent[i-1]); gap < 23*time.Hour || gap > 25*time.Hour {
						t.Errorf("hour %d: gap %v before %v", hour, gap, s)
					}
				}
			}
		}
	}
	// The skipped hour: 02:00 on 29 March 2026 doesn't exist in Stockholm; that day's slot is the first valid time, once.
	sc := Schedule{Mode: ModeDaily, Weekday: "monday", Hour: 2, Zone: "Europe/Stockholm"}
	l, _ := sc.Latest(utc(2026, 3, 29, 12, 0))
	if !l.Equal(utc(2026, 3, 29, 1, 0)) { // 03:00 CEST
		t.Errorf("skipped hour slot: %v", l)
	}
	// Weekly across a change: the slot stays 07:00 local.
	w := Schedule{Mode: ModeWeekly, Weekday: "monday", Hour: 7, Zone: "Europe/Stockholm"}
	if l, _ := w.Latest(utc(2026, 3, 30, 12, 0)); !l.Equal(utc(2026, 3, 30, 5, 0)) {
		t.Errorf("monday after the change: %v", l)
	}
	if l, _ := w.Latest(utc(2026, 3, 29, 12, 0)); !l.Equal(utc(2026, 3, 23, 6, 0)) {
		t.Errorf("sunday of the change: %v", l)
	}
}

func TestCatchUp(t *testing.T) {
	sc := DefaultSchedule
	slot := utc(2026, 12, 14, 7, 0)
	for _, c := range []struct {
		now  time.Time
		last time.Time
		due  bool
	}{
		{slot, time.Time{}, true},
		{slot.Add(5*time.Hour + 59*time.Minute), utc(2026, 12, 7, 7, 0), true}, // the worker was down: late, still sent
		{slot.Add(6*time.Hour + time.Minute), utc(2026, 12, 7, 7, 0), false},   // too late: skipped
		{slot.Add(time.Hour), slot, false},                                     // already sent
		{slot.Add(time.Hour), slot.Add(time.Hour), false},
		{slot.Add(-time.Minute), utc(2026, 12, 7, 7, 0), false}, // not yet
	} {
		if _, ok := sc.Due(c.now, c.last); ok != c.due {
			t.Errorf("now %v last %v: due %v, want %v", c.now, c.last, ok, c.due)
		}
	}
}

// The worker: nothing at the first start (no backlog); one mail per ticked, enabled recipient at the slot, kind
// summary, the alert filters not applied; once per slot even across restarts; late within six hours, skipped after.
func TestWorkerSchedule(t *testing.T) {
	e := newWenv(t)
	e.tick1("a@example.com", true)
	e.tick1("b@example.com", false)
	c := e.tick1("c@example.com", true)
	if _, err := AddRecipient(e.ctx, e.d, "user:alice", RecipientInput{Address: "d@example.com", MinSeverity: "critical", Kinds: []string{"nothing_like_it"}, Summary: true}); err != nil {
		t.Fatal(err)
	}
	if err := SetRecipientEnabled(e.ctx, e.d, "user:alice", c, false); err != nil {
		t.Fatal(err)
	}
	e.seedFleet()
	// Thursday: nothing is due; the first pass only records the newest slot.
	if r := e.tick(); r.Summaries != 0 || len(e.summaryMails()) != 0 {
		t.Fatalf("first pass: %s", r)
	}
	last, known, _ := LastSlot(e.ctx, e.d)
	if !known || !last.Equal(utc(2026, 12, 7, 7, 0)) {
		t.Fatalf("last slot %v %v", last, known)
	}
	if r := e.tickAt(utc(2026, 12, 14, 6, 59)); r.Summaries != 0 {
		t.Fatalf("a minute early: %s", r)
	}
	r := e.tickAt(utc(2026, 12, 14, 7, 0))
	if r.Summaries != 2 || r.Sent != 2 {
		t.Fatalf("at the slot: %s", r)
	}
	ms := e.summaryMails()
	if len(ms) != 2 || ms[0].State != StateSent || ms[0].Severity != "" {
		t.Fatalf("outbox: %+v", ms)
	}
	got := map[string]bool{}
	for _, m := range ms {
		got[m.Address] = true
		if !strings.HasPrefix(m.Subject, "[MMP] Patch summary 2026-12-14: ") || !strings.Contains(m.Body, "DEVICES (7 active)") || m.RecipientID == nil {
			t.Errorf("mail: %q", m.Subject)
		}
	}
	if !got["a@example.com"] || !got["d@example.com"] || got["b@example.com"] || got["c@example.com"] {
		t.Errorf("recipients of the summary: %v", got) // a ticked, b not ticked, c disabled, d ticked with filters that exclude every alert
	}
	if len(e.mailsTo("a@example.com")) != 1 || len(e.mailsTo("b@example.com")) != 0 || len(e.mailsTo("c@example.com")) != 0 {
		t.Error("mails on the wire")
	}
	// Once only: later passes, and a restart (a new Service on the same database), send nothing for the slot.
	for _, at := range []time.Time{utc(2026, 12, 14, 7, 1), utc(2026, 12, 14, 12, 0)} {
		if r := e.tickAt(at); r.Summaries != 0 {
			t.Errorf("again at %v: %s", at, r)
		}
	}
	svc2 := *e.svc
	if r, err := svc2.Tick(e.ctx); err != nil || r.Summaries != 0 {
		t.Errorf("restart: %s %v", r, err)
	}
	if n := len(e.summaryMails()); n != 2 {
		t.Errorf("%d summary mails", n)
	}
	// The next week: the worker was down at the slot and comes back 5 hours late: sent, once.
	if r := e.tickAt(utc(2026, 12, 21, 12, 0)); r.Summaries != 2 {
		t.Errorf("late within six hours: %s", r)
	}
	if r := e.tickAt(utc(2026, 12, 21, 12, 1)); r.Summaries != 0 {
		t.Errorf("late, again: %s", r)
	}
	// And one that comes back 7 hours late: skipped, with nothing recorded as sent.
	if r := e.tickAt(utc(2026, 12, 28, 14, 0)); r.Summaries != 0 {
		t.Errorf("too late: %s", r)
	}
	if n := len(e.summaryMails()); n != 4 {
		t.Errorf("%d summary mails", n)
	}
}

// Changing the schedule is audited per option and never sends a summary for a time that has passed.
func TestSetSchedule(t *testing.T) {
	e := newWenv(t)
	e.tick1("a@example.com", true)
	e.seedFleet()
	e.tick() // Thursday 10 December: the newest slot is Monday the 7th
	got, err := GetSchedule(e.ctx, e.d)
	if err != nil || got != DefaultSchedule {
		t.Fatalf("default: %+v %v", got, err)
	}
	// Monday 14 December 08:00: the admin moves the time from 07:00 to 08:00 UTC... after the slot has passed.
	e.clock = utc(2026, 12, 14, 8, 30)
	if err := SetSchedule(e.ctx, e.d, "user:alice", e.clock, Schedule{Mode: ModeWeekly, Weekday: "monday", Hour: 8, Zone: "Europe/Stockholm"}); err != nil {
		t.Fatal(err)
	}
	// Stockholm 08:00 is 07:00 UTC, which has passed (the 14th, 07:00 UTC): not sent late because of the change.
	if r := e.tick(); r.Summaries != 0 {
		t.Errorf("sent for a passed slot after a change: %s", r)
	}
	if r := e.tickAt(utc(2026, 12, 21, 7, 0)); r.Summaries != 1 {
		t.Errorf("next week: %s", r)
	}
	// Audit: one option.set per changed option, with old and new value (the hour as a number).
	rows, _ := e.d.Query("SELECT actor, object_ref, data FROM audit_log WHERE action = 'option.set' ORDER BY seq")
	defer rows.Close()
	type ch struct{ Old, Value any }
	seen := map[string]ch{}
	for rows.Next() {
		var actor, ref, data string
		rows.Scan(&actor, &ref, &data)
		var c ch
		json.Unmarshal([]byte(data), &c)
		seen[ref] = c
		if actor != "user:alice" {
			t.Errorf("actor %q", actor)
		}
	}
	if len(seen) != 2 || seen[OptSummaryHour].Old != float64(7) || seen[OptSummaryHour].Value != float64(8) ||
		seen[OptSummaryZone].Old != "UTC" || seen[OptSummaryZone].Value != "Europe/Stockholm" {
		t.Errorf("audit: %+v", seen)
	}
	// The same values again: no write, no audit.
	var before, after int
	e.d.QueryRow("SELECT COUNT(*) FROM audit_log").Scan(&before)
	if err := SetSchedule(e.ctx, e.d, "user:alice", e.clock, Schedule{Mode: ModeWeekly, Weekday: "monday", Hour: 8, Zone: "Europe/Stockholm"}); err != nil {
		t.Fatal(err)
	}
	e.d.QueryRow("SELECT COUNT(*) FROM audit_log").Scan(&after)
	if before != after {
		t.Error("an unchanged schedule was audited")
	}
	// A bad value is refused and nothing changes.
	if err := SetSchedule(e.ctx, e.d, "user:alice", e.clock, Schedule{Mode: ModeDaily, Weekday: "monday", Hour: 25, Zone: "UTC"}); err != ErrHour {
		t.Errorf("hour 25: %v", err)
	}
	if got, _ = GetSchedule(e.ctx, e.d); got.Hour != 8 || got.Mode != ModeWeekly {
		t.Errorf("after a refused change: %+v", got)
	}
	// Off: nothing is due and there is no next slot.
	if err := SetSchedule(e.ctx, e.d, "user:alice", e.clock, Schedule{Mode: ModeOff, Weekday: "monday", Hour: 8, Zone: "UTC"}); err != nil {
		t.Fatal(err)
	}
	if r := e.tickAt(utc(2026, 12, 28, 8, 0)); r.Summaries != 0 {
		t.Errorf("off: %s", r)
	}
	// A stored value that is out of range is the default for that option.
	e.d.Exec("UPDATE server_options SET value = '99' WHERE name = ?", OptSummaryHour)
	if got, _ = GetSchedule(e.ctx, e.d); got.Hour != DefaultSchedule.Hour {
		t.Errorf("bad stored hour: %+v", got)
	}
}

// The tick on a recipient: add, update, audit with old and new; an update that changes nothing is not audited.
func TestRecipientSummaryTick(t *testing.T) {
	e := newWenv(t)
	id := e.tick1("a@example.com", false)
	r, _ := GetRecipient(e.ctx, e.d, id)
	if r.Summary {
		t.Fatal("the tick is on by default")
	}
	in := RecipientInput{MinSeverity: r.MinSeverity, Kinds: r.Kinds, Note: r.Note, Summary: true}
	if err := UpdateRecipient(e.ctx, e.d, "user:alice", id, in); err != nil {
		t.Fatal(err)
	}
	if err := UpdateRecipient(e.ctx, e.d, "user:alice", id, in); err != nil { // unchanged
		t.Fatal(err)
	}
	if r, _ = GetRecipient(e.ctx, e.d, id); !r.Summary {
		t.Fatal("not ticked")
	}
	rows, _ := e.d.Query("SELECT action, data FROM audit_log WHERE action LIKE 'notify.recipient.%' ORDER BY seq")
	defer rows.Close()
	var acts []string
	var last string
	for rows.Next() {
		var a, d string
		rows.Scan(&a, &d)
		acts = append(acts, a)
		last = d
	}
	if strings.Join(acts, ",") != "notify.recipient.add,notify.recipient.update" {
		t.Errorf("audit rows: %v", acts)
	}
	var d struct{ Old, Value map[string]any }
	json.Unmarshal([]byte(last), &d)
	if d.Old["summary"] != false || d.Value["summary"] != true {
		t.Errorf("audit data: %s", last)
	}
	// Disabled: gets nothing, whatever the tick.
	SetRecipientEnabled(e.ctx, e.d, "user:alice", id, false)
	if rs, _ := SummaryRecipients(e.ctx, e.d); len(rs) != 0 {
		t.Errorf("disabled recipient in %v", rs)
	}
	if n, err := e.svc.SendSummary(e.ctx, "user:alice", ""); err != nil || n != 0 {
		t.Errorf("send to nobody: %d %v", n, err)
	}
}

// Send now: to the ticked recipients, or to one address; queued as kind summary, audited, outside the schedule.
func TestSendSummaryNow(t *testing.T) {
	e := newWenv(t)
	e.seedFleet()
	e.tick1("a@example.com", true)
	e.tick1("b@example.com", false)
	e.tick() // marks the slot
	n, err := e.svc.SendSummary(e.ctx, "admin:root", "")
	if err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
	if n, err = e.svc.SendSummary(e.ctx, "admin:root", " b@example.com "); err != nil || n != 1 {
		t.Fatalf("one address: %d %v", n, err)
	}
	if _, err = e.svc.SendSummary(e.ctx, "admin:root", "Evil <x@example.com>"); err != ErrAddress {
		t.Errorf("bad address: %v", err)
	}
	if _, err = e.svc.SendSummary(e.ctx, "admin:root", "new@example.com"); err != nil { // not a recipient: a one-off
		t.Fatal(err)
	}
	ms := e.summaryMails()
	if len(ms) != 3 || ms[0].State != StateQueued {
		t.Fatalf("outbox: %+v", ms)
	}
	if r := e.tick(); r.Sent != 3 {
		t.Errorf("sent: %s", r)
	}
	var audits int
	e.d.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'notify.summary' AND actor = 'admin:root'").Scan(&audits)
	if audits != 3 {
		t.Errorf("%d audit rows", audits)
	}
	// The slot mark is untouched: the Monday slot still comes.
	if r := e.tickAt(utc(2026, 12, 14, 7, 0)); r.Summaries != 1 {
		t.Errorf("scheduled after a manual send: %s", r)
	}
}

// summary_tz that was never set is the server's zone (config time_zone); a set one wins, and a bad stored one falls back.
func TestSummaryZoneDefaultsToServerZone(t *testing.T) {
	e := newWenv(t)
	t.Cleanup(func() { serverZone.Store("UTC") })
	if got, err := GetSchedule(e.ctx, e.d); err != nil || got.Zone != "UTC" {
		t.Fatalf("no server zone: %+v %v", got, err)
	}
	SetServerZone("Europe/Stockholm")
	SetServerZone("Mars/Olympus") // ignored
	got, err := GetSchedule(e.ctx, e.d)
	if err != nil || got.Zone != "Europe/Stockholm" || got.Hour != 7 || got.Mode != ModeWeekly {
		t.Fatalf("server zone: %+v %v", got, err)
	}
	// Monday 07:00 Stockholm is 06:00 UTC in winter.
	if slot, ok := got.Latest(utc(2026, 12, 14, 12, 0)); !ok || !slot.Equal(utc(2026, 12, 14, 6, 0)) {
		t.Fatalf("slot %v", slot)
	}
	// Explicitly set: wins over the server zone, also when it is UTC.
	if _, err := e.d.Exec("INSERT INTO server_options (name, value, updated_by, updated_at) VALUES ('summary_tz', 'America/New_York', 'x', NOW(6))"); err != nil {
		t.Fatal(err)
	}
	if got, _ = GetSchedule(e.ctx, e.d); got.Zone != "America/New_York" {
		t.Fatalf("explicit: %+v", got)
	}
	e.d.Exec("UPDATE server_options SET value = 'UTC' WHERE name = 'summary_tz'")
	if got, _ = GetSchedule(e.ctx, e.d); got.Zone != "UTC" {
		t.Fatalf("explicit UTC: %+v", got)
	}
	e.d.Exec("UPDATE server_options SET value = 'Not/AZone' WHERE name = 'summary_tz'")
	if got, _ = GetSchedule(e.ctx, e.d); got.Zone != "Europe/Stockholm" {
		t.Fatalf("bad stored value: %+v", got)
	}
}
