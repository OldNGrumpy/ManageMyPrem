// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package standingwatch_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"mmp/common/devtrust"
	"mmp/common/payload"
	"mmp/server/internal/fixture"
	"mmp/server/internal/jobs"
	"mmp/server/internal/rollout"
	"mmp/server/internal/scheduler"
	"mmp/server/internal/settings"
	"mmp/server/internal/standingstore"
	"mmp/server/internal/standingwatch"
)

type world struct {
	t     *testing.T
	f     *fixture.Fixture
	ctx   context.Context
	now   time.Time
	other string // a second device, which standing approvals made here don't cover
}

func newWorld(t *testing.T, extra ...payload.Task) *world {
	f := fixture.New(t, extra...)
	cls := devtrust.DefaultClass() // standing approvals are allowed for the class, as in the lab
	cls.AllowStandingApprovals = true
	be, _ := f.Keys.Baseline(2, time.Now().Unix(), map[string]payload.ClassBaseline{"lab": cls})
	f.Import(t, be)
	other, _ := f.AddDevice(t, "second", "ubuntu")
	return &world{t: t, f: f, ctx: context.Background(), now: time.Now().Truncate(time.Second), other: other}
}

func (w *world) store() *standingstore.Store {
	return &standingstore.Store{DB: w.f.DB, InstallationID: w.f.Installation, Now: func() time.Time { return w.now }}
}

func (w *world) watcher() *standingwatch.Watcher {
	return &standingwatch.Watcher{DB: w.f.DB, Now: func() time.Time { return w.now }}
}

func (w *world) tick() standingwatch.Result {
	w.t.Helper()
	r, err := w.watcher().Tick(w.ctx)
	if err != nil {
		w.t.Fatal(err)
	}
	return r
}

// approval makes a signed (active) standing approval for the uptime task on the fixture's device, valid from..until
// relative to now.
func (w *world) approval(purpose string, from, until time.Duration, mod ...func(*payload.StandingApproval)) *standingstore.Row {
	w.t.Helper()
	sa := payload.StandingApproval{ValidFrom: w.now.Add(from).Unix(), ValidUntil: w.now.Add(until).Unix(), Purpose: purpose,
		Tasks: []payload.StandingTask{{TaskID: "lab.uptime"}}, DeviceIDs: []string{w.f.DeviceID}, MaxJobsPerDevicePerDay: 4}
	for _, m := range mod {
		m(&sa)
	}
	r, _, err := w.store().Create(w.ctx, sa, "admin:root")
	if err != nil {
		w.t.Fatal(err)
	}
	w.sign(r.StandingID)
	return r
}

// sign is what package approvals leaves after the approvers' signatures.
func (w *world) sign(id string) {
	w.t.Helper()
	if _, err := w.f.DB.Exec("UPDATE standing_approvals SET state = 'active', approvers = JSON_ARRAY('u1') WHERE standing_id = ?", id); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) schedule(name, standingID string, dev ...string) string {
	w.t.Helper()
	if len(dev) == 0 {
		dev = []string{w.f.DeviceID}
	}
	s, err := scheduler.Put(w.ctx, w.f.DB, scheduler.Schedule{Name: name, TaskDigest: w.f.Tasks["lab.uptime"], RRule: "FREQ=DAILY;BYHOUR=2;BYMINUTE=10", TZ: "UTC",
		ValidityS: 3600, StandingID: standingID, Rule: settings.Rule{DeviceIDs: dev}}, "admin:root")
	if err != nil {
		w.t.Fatal(err)
	}
	return s.ID
}

func (w *world) standingOf(schedule string) (s string) {
	w.t.Helper()
	if err := w.f.DB.QueryRow("SELECT COALESCE(standing_id, '') FROM schedules WHERE schedule_id = ?", schedule).Scan(&s); err != nil {
		w.t.Fatal(err)
	}
	return s
}

func (w *world) count(q string, args ...any) (n int) {
	w.t.Helper()
	if err := w.f.DB.QueryRow(q, args...).Scan(&n); err != nil {
		w.t.Fatal(err)
	}
	return n
}

func (w *world) alert(kind, ref string) (state, severity, text string, found bool) {
	w.t.Helper()
	err := w.f.DB.QueryRow("SELECT state, severity, JSON_UNQUOTE(JSON_EXTRACT(data, '$.text')) FROM alerts WHERE kind = ? AND object_ref = ?", kind, ref).Scan(&state, &severity, &text)
	return state, severity, text, err == nil
}

const day = 24 * time.Hour

func TestExpiringAlertRaisedOnceAndWorded(t *testing.T) {
	w := newWorld(t)
	old := w.approval("Weekly uptime", -20*day, 5*day)
	w.approval("Far away", -1*day, 30*day)
	w.schedule("nightly", old.StandingID)
	w.schedule("off", old.StandingID)
	w.f.DB.Exec("UPDATE schedules SET enabled = FALSE WHERE name = 'off'")

	if r := w.tick(); r.Raised != 1 {
		t.Fatalf("first tick: %+v", r)
	}
	state, sev, text, ok := w.alert(standingwatch.AlertExpiring, old.StandingID)
	if !ok || state != "open" || sev != "warning" {
		t.Fatalf("alert %v %q %q", ok, state, sev)
	}
	for _, want := range []string{"Weekly uptime", w.now.Add(5 * day).UTC().Format("2006-01-02 15:04 UTC"), "schedule nightly", "no renewal yet", "mmp-admin standing renew " + old.StandingID} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "schedule off") {
		t.Errorf("a disabled schedule is listed:\n%s", text)
	}
	// Dedupe: nothing new while it stays in the window, an hour or a day on.
	for _, d := range []time.Duration{time.Minute, time.Hour, day} {
		w.now = w.now.Add(d)
		if r := w.tick(); r.Raised+r.Resolved != 0 {
			t.Fatalf("tick %v later: %+v", d, r)
		}
	}
	if n := w.count("SELECT COUNT(*) FROM alerts WHERE kind = ?", standingwatch.AlertExpiring); n != 1 {
		t.Fatalf("%d alerts", n)
	}
	// Mailed like the others: the alert is a plain row the notification pass takes (notified_at NULL).
	if n := w.count("SELECT COUNT(*) FROM alerts WHERE kind = ? AND notified_at IS NULL AND device_id IS NULL", standingwatch.AlertExpiring); n != 1 {
		t.Fatal("alert not in the notification queue shape")
	}
}

func TestWarnDaysOption(t *testing.T) {
	w := newWorld(t)
	a := w.approval("ten days", -1*day, 10*day)
	if r := w.tick(); r.Raised != 0 {
		t.Fatalf("10 days away with the default 7: %+v", r)
	}
	if n, _ := standingwatch.WarnDays(w.ctx, w.f.DB); n != 7 {
		t.Fatalf("default %d", n)
	}
	for _, bad := range []int64{0, -1, 61, 365} {
		if err := standingwatch.SetWarnDays(w.ctx, w.f.DB, "user:x", bad); !errors.Is(err, standingwatch.ErrWarnDaysRange) {
			t.Fatalf("%d: %v", bad, err)
		}
	}
	if err := standingwatch.SetWarnDays(w.ctx, w.f.DB, "user:x", 14); err != nil {
		t.Fatal(err)
	}
	if n, _ := standingwatch.WarnDays(w.ctx, w.f.DB); n != 14 {
		t.Fatalf("set %d", n)
	}
	var actor, data string
	if err := w.f.DB.QueryRow("SELECT actor, data FROM audit_log WHERE action = 'option.set' AND object_ref = 'standing_warn_days'").Scan(&actor, &data); err != nil ||
		actor != "user:x" || !strings.Contains(data, `"old":7`) || !strings.Contains(data, `"value":14`) {
		t.Fatalf("audit %q %s %v", actor, data, err)
	}
	if r := w.tick(); r.Raised != 1 {
		t.Fatalf("with 14 days: %+v", r)
	}
	// Back to 7: the approval isn't in the window any more, the alert is resolved.
	standingwatch.SetWarnDays(w.ctx, w.f.DB, "user:x", 7)
	if r := w.tick(); r.Resolved != 1 {
		t.Fatalf("window narrowed: %+v", r)
	}
	if st, _, _, _ := w.alert(standingwatch.AlertExpiring, a.StandingID); st != "resolved" {
		t.Fatal(st)
	}
	// A stored value out of range (not written by the setter) means the default.
	w.f.DB.Exec("UPDATE server_options SET value = '500' WHERE name = 'standing_warn_days'")
	if n, _ := standingwatch.WarnDays(w.ctx, w.f.DB); n != 7 {
		t.Fatalf("out of range %d", n)
	}
}

func TestExpiringResolvedByRenewalOrRevoke(t *testing.T) {
	w := newWorld(t)
	a := w.approval("to renew", -20*day, 3*day)
	b := w.approval("to revoke", -20*day, 3*day)
	if r := w.tick(); r.Raised != 2 {
		t.Fatalf("%+v", r)
	}
	// A pending renewal doesn't resolve it: nothing covers the days after the end until it is signed.
	rn, _, err := w.store().Renew(w.ctx, a.StandingID, "user:u1", 0)
	if err != nil {
		t.Fatal(err)
	}
	if r := w.tick(); r.Resolved != 0 {
		t.Fatalf("pending renewal: %+v", r)
	}
	// Signed: the renewal is active, the alert is resolved.
	w.sign(rn.StandingID)
	if r := w.tick(); r.Resolved != 1 {
		t.Fatalf("active renewal: %+v", r)
	}
	if st, _, _, _ := w.alert(standingwatch.AlertExpiring, a.StandingID); st != "resolved" {
		t.Fatal(st)
	}
	if st, _, _, _ := w.alert(standingwatch.AlertExpiring, b.StandingID); st != "open" {
		t.Fatal(st)
	}
	// Revoked: resolved.
	if err := w.store().Revoke(w.ctx, b.StandingID, "admin:root"); err != nil {
		t.Fatal(err)
	}
	if r := w.tick(); r.Resolved != 1 {
		t.Fatalf("revoked: %+v", r)
	}
	// The renewal is revoked again: the old approval is unrenewed and its alert is open again (and queued for mail again).
	w.f.DB.Exec("UPDATE alerts SET notified_at = NOW(6) WHERE kind = ?", standingwatch.AlertExpiring)
	if err := w.store().Revoke(w.ctx, rn.StandingID, "admin:root"); err != nil {
		t.Fatal(err)
	}
	if r := w.tick(); r.Raised != 1 {
		t.Fatalf("renewal revoked: %+v", r)
	}
	if st, _, _, _ := w.alert(standingwatch.AlertExpiring, a.StandingID); st != "open" {
		t.Fatal(st)
	}
	if n := w.count("SELECT COUNT(*) FROM alerts WHERE kind = ? AND object_ref = ? AND notified_at IS NULL", standingwatch.AlertExpiring, a.StandingID); n != 1 {
		t.Fatal("a reopened alert isn't queued for mail")
	}
	if n := w.count("SELECT COUNT(*) FROM alerts WHERE kind = ?", standingwatch.AlertExpiring); n != 2 {
		t.Fatalf("%d alerts, still one per approval", n)
	}
}

func TestExpiredAlert(t *testing.T) {
	w := newWorld(t)
	used := w.approval("used", -30*day, -time.Hour)
	unused := w.approval("unused", -30*day, -time.Hour)
	disabledOnly := w.approval("only a disabled schedule", -30*day, -time.Hour)
	w.schedule("stalled", used.StandingID)
	w.schedule("asleep", disabledOnly.StandingID)
	w.f.DB.Exec("UPDATE schedules SET enabled = FALSE WHERE name = 'asleep'")
	if r := w.tick(); r.Raised != 1 {
		t.Fatalf("%+v", r)
	}
	st, sev, text, ok := w.alert(standingwatch.AlertExpired, used.StandingID)
	if !ok || st != "open" || sev != "high" || !strings.Contains(text, "schedule stalled") || !strings.Contains(text, "expired") {
		t.Fatalf("%v %q %q %q", ok, st, sev, text)
	}
	for _, id := range []string{unused.StandingID, disabledOnly.StandingID} {
		if _, _, _, ok := w.alert(standingwatch.AlertExpired, id); ok {
			t.Errorf("expired alert for %s, which no enabled schedule uses", id)
		}
	}
	if n := w.count("SELECT COUNT(*) FROM alerts WHERE kind = ?", standingwatch.AlertExpiring); n != 0 {
		t.Fatal("an expired approval is not 'expiring'")
	}
	for i := 0; i < 3; i++ { // once
		w.now = w.now.Add(time.Hour)
		if r := w.tick(); r.Raised != 0 {
			t.Fatalf("again: %+v", r)
		}
	}
	// The schedule moves to another approval: no longer stalled, resolved.
	other := w.approval("replacement", -1*day, 30*day)
	if _, err := scheduler.Put(w.ctx, w.f.DB, scheduler.Schedule{Name: "stalled", TaskDigest: w.f.Tasks["lab.uptime"], RRule: "FREQ=DAILY;BYHOUR=2;BYMINUTE=10", TZ: "UTC",
		ValidityS: 3600, StandingID: other.StandingID, Rule: settings.Rule{DeviceIDs: []string{w.f.DeviceID}}}, "admin:root"); err != nil {
		t.Fatal(err)
	}
	if r := w.tick(); r.Resolved != 1 {
		t.Fatalf("%+v", r)
	}
}

// The renewal of an approval that ended: late, but the schedules still move, the expired alert resolves with the move.
func TestExpiredThenRenewedMovesAndResolves(t *testing.T) {
	w := newWorld(t)
	old := w.approval("late", -30*day, -time.Hour)
	sid := w.schedule("late-sched", old.StandingID)
	w.tick()
	rn, _, err := w.store().Renew(w.ctx, old.StandingID, "user:u1", 0)
	if err != nil {
		t.Fatal(err)
	}
	if rn.SA.ValidFrom != w.now.Unix() || rn.SA.ValidUntil != w.now.Unix()+(old.SA.ValidUntil-old.SA.ValidFrom) {
		t.Fatalf("dates %d..%d", rn.SA.ValidFrom, rn.SA.ValidUntil)
	}
	if r := w.tick(); r.Moved != 0 || w.standingOf(sid) != old.StandingID {
		t.Fatalf("moved before the signature: %+v", r)
	}
	w.sign(rn.StandingID)
	if r := w.tick(); r.Moved != 1 || r.Resolved != 1 || w.standingOf(sid) != rn.StandingID {
		t.Fatalf("after: %+v standing %s", r, w.standingOf(sid))
	}
	if st, _, _, _ := w.alert(standingwatch.AlertExpired, old.StandingID); st != "resolved" {
		t.Fatal(st)
	}
}

func TestRenewPayload(t *testing.T) {
	n := func(v int64) *int64 { return &v }
	pt := fixture.Script("lab.params", "true\n", "text")
	pt.Params = map[string]payload.ParamSpec{"count": {Type: "int", Min: n(0), Max: n(100)}}
	w := newWorld(t, pt)
	old := w.approval("Patch the lab", -10*day, 20*day, func(sa *payload.StandingApproval) {
		sa.Tasks = []payload.StandingTask{{TaskID: "lab.uptime"}, {TaskID: "lab.params", ParamConstraints: map[string]payload.Constraint{"count": {Max: n(10)}}}}
		sa.DeviceClasses, sa.WindowIDs, sa.MaxJobsPerDevicePerDay = []string{"lab"}, []string{"always"}, 3
	})
	st := w.store()
	// The default: as long as the old one (30 days), starting 24 hours before the old one ends so the two overlap.
	rn, warns, err := st.Renew(w.ctx, old.StandingID, "user:olle", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(warns) != 0 {
		t.Fatalf("warnings %v", warns)
	}
	if rn.State != "pending" || rn.Renews != old.StandingID || rn.StandingID == old.StandingID || rn.CreatedBy != "user:olle" || len(rn.Approvers) != 0 {
		t.Fatalf("row %+v", rn)
	}
	if rn.SA.ValidFrom != old.SA.ValidUntil-86400 || rn.SA.ValidUntil != rn.SA.ValidFrom+30*86400 || rn.SA.ValidFrom >= old.SA.ValidUntil {
		t.Fatalf("dates %d..%d (old %d..%d)", rn.SA.ValidFrom, rn.SA.ValidUntil, old.SA.ValidFrom, old.SA.ValidUntil)
	}
	if want := "Patch the lab (renewal of " + old.StandingID[:8] + ")"; rn.SA.Purpose != want {
		t.Fatalf("purpose %q", rn.SA.Purpose)
	}
	a, b := old.SA, rn.SA
	a.StandingID, b.StandingID, a.ValidFrom, b.ValidFrom, a.ValidUntil, b.ValidUntil, a.Purpose, b.Purpose = "", "", 0, 0, 0, 0, "", ""
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("scope differs:\nold %+v\nnew %+v", a, b)
	}
	// What was stored is what was returned, and it is a valid pending draft that mmp-approve can fetch.
	got, err := standingstore.Get(w.ctx, w.f.DB, rn.StandingID)
	if err != nil || got.Renews != old.StandingID || got.State != "pending" || got.SA.Purpose != rn.SA.Purpose {
		t.Fatalf("stored %+v %v", got, err)
	}
	var actor, action, data string
	if err := w.f.DB.QueryRow("SELECT actor, action, data FROM audit_log WHERE object_ref = ? ", rn.StandingID).Scan(&actor, &action, &data); err != nil ||
		actor != "user:olle" || action != "standing.renew" || !strings.Contains(data, old.StandingID) {
		t.Fatalf("audit %q %q %s %v", actor, action, data, err)
	}
	if n := w.count("SELECT COUNT(*) FROM audit_log WHERE action = 'standing.create' AND object_ref = ?", rn.StandingID); n != 0 {
		t.Fatal("a renewal is audited as standing.renew only")
	}
	// A second renewal while this one isn't revoked is refused, naming it; after a revoke it can be made.
	_, _, err = st.Renew(w.ctx, old.StandingID, "user:olle", 0)
	var ex *standingstore.RenewalExistsError
	if !errors.As(err, &ex) || ex.Existing != rn.StandingID {
		t.Fatalf("second renewal: %v", err)
	}
	if err := st.Revoke(w.ctx, rn.StandingID, "admin:root"); err != nil {
		t.Fatal(err)
	}
	// --days: the length instead of the old one's.
	r2, _, err := st.Renew(w.ctx, old.StandingID, "user:olle", 14)
	if err != nil || r2.SA.ValidFrom != old.SA.ValidUntil-86400 || r2.SA.ValidUntil != r2.SA.ValidFrom+14*86400 {
		t.Fatalf("days 14: %v %+v", err, r2)
	}
	// A renewal of a renewal doesn't pile suffixes up.
	w.sign(r2.StandingID)
	r3, _, err := st.Renew(w.ctx, r2.StandingID, "user:olle", 0)
	if err != nil || r3.SA.Purpose != "Patch the lab (renewal of "+r2.StandingID[:8]+")" {
		t.Fatalf("chain: %v %q", err, r3.SA.Purpose)
	}
	for _, d := range []int64{-1, 91, 1000} {
		if _, _, err := st.Renew(w.ctx, r2.StandingID, "user:olle", d); err == nil {
			t.Errorf("days %d accepted", d)
		}
	}
}

func TestRenewDatesRule(t *testing.T) {
	w := newWorld(t)
	st := w.store()
	now := w.now.Unix()
	// Always the full length, even when the old one is 90 days long and has 80 days left: no 90-days-from-now cap.
	long := w.approval("long", -10*day, 80*day)
	rn, warns, err := st.Renew(w.ctx, long.StandingID, "user:u", 0)
	if err != nil || len(warns) != 0 || rn.SA.ValidFrom != long.SA.ValidUntil-86400 || rn.SA.ValidUntil-rn.SA.ValidFrom != 90*86400 {
		t.Fatalf("full length: %v %v %+v", err, warns, rn)
	}
	// Ending within a day of the limit used to be refused; now it renews like any other.
	edge := w.approval("edge", 5*day, 95*day)
	if r, _, err := st.Renew(w.ctx, edge.StandingID, "user:u", 0); err != nil || r.SA.ValidUntil-r.SA.ValidFrom != 90*86400 {
		t.Fatalf("edge: %v", err)
	}
	// An approval that ends in less than 24 hours: the renewal starts now, not in the past.
	soon := w.approval("soon", -29*day, 5*time.Hour)
	if r, _, err := st.Renew(w.ctx, soon.StandingID, "user:u", 0); err != nil || r.SA.ValidFrom != now || r.SA.ValidUntil != now+int64(29*86400+5*3600) {
		t.Fatalf("soon: %v %+v", err, r)
	}
	// One that has ended renews from now.
	gone := w.approval("ended", -40*day, -2*day)
	if r, _, err := st.Renew(w.ctx, gone.StandingID, "user:u", 0); err != nil || r.SA.ValidFrom != now || r.SA.ValidUntil != now+38*86400 {
		t.Fatalf("ended: %v %+v", err, r)
	}
	// days overrides the length.
	d90 := w.approval("days", -1*day, 10*day)
	if r, _, err := st.Renew(w.ctx, d90.StandingID, "user:u", 90); err != nil || r.SA.ValidUntil-r.SA.ValidFrom != 90*86400 {
		t.Fatalf("days 90: %v", err)
	}
	// An approval shorter than the overlap still gets a renewal that ends later than it.
	tiny := w.approval("tiny", -time.Hour, 5*time.Hour)
	if r, _, err := st.Renew(w.ctx, tiny.StandingID, "user:u", 0); err != nil || r.SA.ValidUntil <= tiny.SA.ValidUntil || r.SA.ValidFrom >= tiny.SA.ValidUntil {
		t.Fatalf("tiny: %v %+v", err, r)
	}
}

func TestRenewDates(t *testing.T) {
	d := int64(86400)
	for _, c := range []struct{ from, until, now, days, wf, wu int64 }{
		{0, 30 * d, 20 * d, 0, 29 * d, 59 * d},                // the usual: 24 hours before the end
		{0, 30 * d, 29*d + 3600, 0, 29*d + 3600, 59*d + 3600}, // inside the last day: now
		{0, 30 * d, 40 * d, 0, 40 * d, 70 * d},                // ended: now
		{0, 30 * d, 20 * d, 7, 29 * d, 36 * d},                // days
		{0, 3600, 0, 0, 1800, 5400},                           // shorter than the overlap: half the length
	} {
		if f, u := standingstore.RenewDates(c.from, c.until, c.now, c.days); f != c.wf || u != c.wu {
			t.Errorf("%+v: got %d..%d", c, f, u)
		}
	}
}

func TestRenewRefusals(t *testing.T) {
	w := newWorld(t)
	st := w.store()
	// Pending (not signed) and revoked ones can't be renewed; unknown ones aren't found.
	sa := payload.StandingApproval{Purpose: "draft", Tasks: []payload.StandingTask{{TaskID: "lab.uptime"}}, DeviceIDs: []string{w.f.DeviceID},
		MaxJobsPerDevicePerDay: 1, ValidUntil: w.now.Add(10 * day).Unix()}
	draft, _, err := st.Create(w.ctx, sa, "admin:root")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.Renew(w.ctx, draft.StandingID, "user:u", 0); !errors.Is(err, standingstore.ErrNotRenewable) || !strings.Contains(err.Error(), "pending") {
		t.Fatalf("pending: %v", err)
	}
	w.sign(draft.StandingID)
	st.Revoke(w.ctx, draft.StandingID, "admin:root")
	if _, _, err := st.Renew(w.ctx, draft.StandingID, "user:u", 0); !errors.Is(err, standingstore.ErrNotRenewable) || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("revoked: %v", err)
	}
	if _, _, err := st.Renew(w.ctx, "01a00000-0000-7000-8000-0000000000ee", "user:u", 0); !errors.Is(err, standingstore.ErrNotFound) {
		t.Fatalf("unknown: %v", err)
	}
	// Revoked by an imported REVOCATION counts too.
	rev := w.approval("revoked by import", -1*day, 10*day)
	w.f.DB.Exec("INSERT INTO revoked (kind, ref, revocation_seq) VALUES ('standing_id', ?, 1)", rev.StandingID)
	if _, _, err := st.Renew(w.ctx, rev.StandingID, "user:u", 0); !errors.Is(err, standingstore.ErrNotRenewable) {
		t.Fatalf("imported revocation: %v", err)
	}
}

func TestHandOverMovesOnceAndOnlyWhenActive(t *testing.T) {
	w := newWorld(t)
	old := w.approval("nightly", -20*day, 3*day)
	s1, s2 := w.schedule("one", old.StandingID), w.schedule("two", old.StandingID)
	unrelated := w.approval("unrelated", -1*day, 40*day)
	s3 := w.schedule("three", unrelated.StandingID)
	// A job created under the old approval before the hand-over (a plain job, marked as one: signing a real one
	// needs approvers; the run-time database account may not write jobs.standing_id, then the check is skipped).
	jid, _, err := w.f.Creator.Create(w.ctx, jobs.Request{DeviceID: w.f.DeviceID, TaskDigest: w.f.Tasks["lab.uptime"], NotBefore: w.now.Unix() + 60, CreatedBy: "admin:root"})
	if err != nil {
		t.Fatal(err)
	}
	_, markErr := w.f.DB.Exec("UPDATE jobs SET standing_id = ? WHERE job_id = ?", old.StandingID, jid)
	jobsUnder := func(id string) int { return w.count("SELECT COUNT(*) FROM jobs WHERE standing_id = ?", id) }
	rn, _, err := w.store().Renew(w.ctx, old.StandingID, "user:u", 0)
	if err != nil {
		t.Fatal(err)
	}
	// Pending: not before.
	if r := w.tick(); r.Moved != 0 || w.standingOf(s1) != old.StandingID {
		t.Fatalf("pending: %+v", r)
	}
	w.sign(rn.StandingID)
	// Signed but not valid yet (it starts a day before the old one ends): nothing moves, and it counts as renewed.
	if r := w.tick(); r.Moved != 0 || r.Resolved != 1 || w.standingOf(s1) != old.StandingID {
		t.Fatalf("signed, not yet valid: %+v", r)
	}
	if st, _, _, _ := w.alert(standingwatch.AlertExpiring, old.StandingID); st != "resolved" {
		t.Fatalf("expiring alert of a renewed approval: %q", st)
	}
	w.now = w.now.Add(2*day + time.Hour)
	r := w.tick()
	if r.Moved != 2 || r.Blocked != 0 || w.standingOf(s1) != rn.StandingID || w.standingOf(s2) != rn.StandingID || w.standingOf(s3) != unrelated.StandingID {
		t.Fatalf("active: %+v %s %s %s", r, w.standingOf(s1), w.standingOf(s2), w.standingOf(s3))
	}
	// Audited per schedule, actor server, with old and new; once.
	rows, err := w.f.DB.Query("SELECT actor, object_ref, data FROM audit_log WHERE action = 'schedule.standing_moved' ORDER BY seq")
	if err != nil {
		t.Fatal(err)
	}
	var seen []string
	for rows.Next() {
		var actor, ref, data string
		rows.Scan(&actor, &ref, &data)
		if actor != "server" || !strings.Contains(data, `"old":"`+old.StandingID+`"`) || !strings.Contains(data, `"new":"`+rn.StandingID+`"`) {
			t.Errorf("audit %q %s", actor, data)
		}
		seen = append(seen, ref)
	}
	rows.Close()
	if len(seen) != 2 {
		t.Fatalf("audit rows %v", seen)
	}
	if r := w.tick(); r.Moved != 0 {
		t.Fatalf("second pass: %+v", r)
	}
	if n := w.count("SELECT COUNT(*) FROM audit_log WHERE action = 'schedule.standing_moved'"); n != 2 {
		t.Fatalf("%d audit rows after a second pass", n)
	}
	// Jobs already created stay under the old approval.
	if jobsUnder(rn.StandingID) != 0 || (markErr == nil && jobsUnder(old.StandingID) != 1) {
		t.Fatalf("jobs: %d under old, %d under new", jobsUnder(old.StandingID), jobsUnder(rn.StandingID))
	}
	// The expiring alert resolved with the move (renewal active).
	if st, _, _, ok := w.alert(standingwatch.AlertExpiring, old.StandingID); !ok || st != "resolved" {
		t.Fatalf("alert %v %q", ok, st)
	}
}

// valid_from in the future (a renewal starts 24 hours before the old one ends): signed, but not yet valid: no move,
// and no expiring or expired alert for the old approval; it moves when the renewal starts, before the old one ends.
func TestHandOverWaitsForValidFrom(t *testing.T) {
	w := newWorld(t)
	old := w.approval("nightly", -20*day, 3*day)
	sid := w.schedule("one", old.StandingID)
	real := w.now
	rn, _, err := w.store().Renew(w.ctx, old.StandingID, "user:u", 0)
	if err != nil {
		t.Fatal(err)
	}
	w.sign(rn.StandingID)
	if r := w.tick(); r.Moved != 0 || w.standingOf(sid) != old.StandingID {
		t.Fatalf("not yet valid: %+v", r)
	}
	if n := w.count("SELECT COUNT(*) FROM alerts WHERE kind IN (?, ?) AND state <> 'resolved'", standingwatch.AlertExpiring, standingwatch.AlertExpired); n != 0 {
		t.Fatalf("%d expiring/expired alerts for an approval whose renewal is signed", n)
	}
	w.now = real.Add(2*day - time.Hour)
	if r := w.tick(); r.Moved != 0 || w.standingOf(sid) != old.StandingID {
		t.Fatalf("still not valid: %+v", r)
	}
	w.now = real.Add(2*day + time.Hour)
	if r := w.tick(); r.Moved != 1 || w.standingOf(sid) != rn.StandingID {
		t.Fatalf("valid: %+v", r)
	}
	if n := w.count("SELECT COUNT(*) FROM alerts WHERE kind IN (?, ?) AND state <> 'resolved'", standingwatch.AlertExpiring, standingwatch.AlertExpired); n != 0 {
		t.Fatalf("%d alerts after the hand-over", n)
	}
}

func TestHandOverRefusedForRevokedOld(t *testing.T) {
	w := newWorld(t)
	old := w.approval("nightly", -20*day, 3*day)
	sid := w.schedule("one", old.StandingID)
	rn, _, _ := w.store().Renew(w.ctx, old.StandingID, "user:u", 0)
	w.sign(rn.StandingID)
	if err := w.store().Revoke(w.ctx, old.StandingID, "admin:root"); err != nil {
		t.Fatal(err)
	}
	if r := w.tick(); r.Moved != 0 || w.standingOf(sid) != old.StandingID {
		t.Fatalf("a revoked approval stays stopped: %+v", r)
	}
}

// A renewal that doesn't cover the schedule isn't moved to; the alert says why, once, and resolves when the schedule
// leaves the old approval.
func TestHandOverNotCoveringRaisesAlert(t *testing.T) {
	w := newWorld(t)
	old := w.approval("nightly", -20*day, 3*day, func(sa *payload.StandingApproval) { sa.DeviceIDs = []string{w.f.DeviceID, w.other} })
	sid := w.schedule("both", old.StandingID, w.f.DeviceID, w.other)
	// A renewal that lost the second device: made as a draft of its own and linked to the old one, as an edited
	// payload would be.
	narrow := w.approval("nightly narrow", -time.Hour, 30*day)
	w.sign(narrow.StandingID)
	if _, err := w.f.DB.Exec(`INSERT INTO standing_approvals (standing_id, digest, envelope, state, valid_from, valid_until, purpose, approvers, created_by, renews, created_at)
		SELECT UUID(), CONCAT('sha256:', SHA2(UUID(), 256)), envelope, 'active', valid_from, valid_until, 'nightly (renewal)', approvers, created_by, ?, NOW(6)
		FROM standing_approvals WHERE standing_id = ?`, old.StandingID, narrow.StandingID); err != nil {
		t.Fatal(err)
	}
	var rid string
	w.f.DB.QueryRow("SELECT standing_id FROM standing_approvals WHERE renews = ?", old.StandingID).Scan(&rid)
	r := w.tick()
	if r.Moved != 0 || r.Blocked != 1 || w.standingOf(sid) != old.StandingID {
		t.Fatalf("%+v standing %s", r, w.standingOf(sid))
	}
	ref := "schedule:" + sid + ":standing:" + rid
	st, sev, text, ok := w.alert(standingwatch.AlertHandoverBlock, ref)
	if !ok || st != "open" || sev != "high" || !strings.Contains(text, "schedule both") || !strings.Contains(text, "doesn't cover the device second") {
		t.Fatalf("alert %v %q %q %q", ok, st, sev, text)
	}
	if n := w.count("SELECT COUNT(*) FROM audit_log WHERE action = 'schedule.standing_moved'"); n != 0 {
		t.Fatal("moved")
	}
	// Dedupe: every pass finds the same problem and raises nothing more.
	for i := 0; i < 3; i++ {
		if r := w.tick(); r.Raised != 0 {
			t.Fatalf("again: %+v", r)
		}
	}
	if n := w.count("SELECT COUNT(*) FROM alerts WHERE kind = ?", standingwatch.AlertHandoverBlock); n != 1 {
		t.Fatalf("%d alerts", n)
	}
	// Someone points the schedule at the narrow approval: the alert resolves.
	if _, err := scheduler.Put(w.ctx, w.f.DB, scheduler.Schedule{Name: "both", TaskDigest: w.f.Tasks["lab.uptime"], RRule: "FREQ=DAILY;BYHOUR=2;BYMINUTE=10", TZ: "UTC",
		ValidityS: 3600, StandingID: narrow.StandingID, Rule: settings.Rule{DeviceIDs: []string{w.f.DeviceID}}}, "admin:root"); err != nil {
		t.Fatal(err)
	}
	if r := w.tick(); r.Resolved < 1 {
		t.Fatalf("%+v", r)
	}
	if st, _, _, _ := w.alert(standingwatch.AlertHandoverBlock, ref); st != "resolved" {
		t.Fatal(st)
	}
}

func TestHandOverRollouts(t *testing.T) {
	w := newWorld(t)
	old := w.approval("rollout cover", -20*day, 3*day, func(sa *payload.StandingApproval) { sa.DeviceIDs = []string{w.f.DeviceID, w.other} })
	eng := &rollout.Engine{DB: w.f.DB, Creator: w.f.Creator}
	create := func(name string, devs ...string) string {
		id, err := eng.Create(w.ctx, rollout.CreateRequest{Name: name, TaskDigest: w.f.Tasks["lab.uptime"], DeviceIDs: devs, Auth: "standing", StandingID: old.StandingID,
			CreatedBy: "admin:root"})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	ok := create("ro-ok", w.f.DeviceID, w.other)
	rn, _, err := w.store().Renew(w.ctx, old.StandingID, "user:u", 0)
	if err != nil {
		t.Fatal(err)
	}
	rolloutStanding := func(id string) (s string) {
		w.f.DB.QueryRow("SELECT standing_id FROM rollouts WHERE rollout_id = ?", id).Scan(&s)
		return s
	}
	if r := w.tick(); r.Moved != 0 || rolloutStanding(ok) != old.StandingID {
		t.Fatalf("pending: %+v", r)
	}
	// The expiring alert names the rollout.
	if _, _, text, _ := w.alert(standingwatch.AlertExpiring, old.StandingID); !strings.Contains(text, "rollout ro-ok") {
		t.Fatalf("alert text %q", text)
	}
	w.sign(rn.StandingID)
	w.now = w.now.Add(2*day + time.Hour) // the renewal starts a day before the old one ends
	if r := w.tick(); r.Moved != 1 || rolloutStanding(ok) != rn.StandingID {
		t.Fatalf("active: %+v %s", r, rolloutStanding(ok))
	}
	if n := w.count("SELECT COUNT(*) FROM audit_log WHERE action = 'rollout.standing_moved' AND actor = 'server' AND object_ref = ?", ok); n != 1 {
		t.Fatal("no audit row")
	}
	// A finished rollout is left alone.
	done := create("ro-done", w.f.DeviceID)
	w.f.DB.Exec("UPDATE rollouts SET state = 'completed' WHERE rollout_id = ?", done)
	w.tick()
	if rolloutStanding(done) != old.StandingID {
		t.Fatal("a completed rollout was moved")
	}
}
