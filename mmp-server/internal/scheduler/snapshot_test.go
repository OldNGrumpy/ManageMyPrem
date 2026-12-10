// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package scheduler_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"mmp/server/internal/fixture"
	"mmp/server/internal/jobs"
	"mmp/server/internal/scheduler"
	"mmp/server/internal/settings"
)

// tickDay moves the clock an hour on (the rule runs at four hours of the day, so each tick has an occurrence of its own and its jobs are new) and ticks; it returns the
// devices that got a job.
func tickDay(t *testing.T, f *fixture.Fixture, base time.Time, clock *time.Time, day int, ids ...string) map[string]bool {
	t.Helper()
	count := func() map[string]int {
		m := map[string]int{}
		rows, err := f.DB.Query("SELECT device_id, COUNT(*) FROM jobs WHERE origin = 'schedule' GROUP BY device_id")
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var d string
			var n int
			rows.Scan(&d, &n)
			m[d] = n
		}
		return m
	}
	before := count()
	*clock = base.Add(time.Duration(day) * time.Hour)
	eng := &scheduler.Engine{DB: f.DB, Creator: &jobs.Creator{DB: f.DB, Signer: f.JobKey, InstallationID: f.Installation, Now: func() time.Time { return *clock }}, Now: func() time.Time { return *clock }}
	if _, err := eng.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for d, n := range count() {
		got[d] = n > before[d]
	}
	return got
}

// daily runs at the hour of at and the three hours after it, at its minute.
func daily(at time.Time) string {
	var hs []string
	for i := 0; i < 4; i++ {
		hs = append(hs, fmt.Sprint(at.Add(time.Duration(i)*time.Hour).Hour()))
	}
	return fmt.Sprintf("FREQ=DAILY;BYHOUR=%s;BYMINUTE=%d", strings.Join(hs, ","), at.Minute())
}

func sorted(x []string) []string { y := slices.Clone(x); slices.Sort(y); return y }

// The snapshot: a rule's tags, classes and "all" are resolved when the schedule is saved; a device that starts
// matching later isn't planned for until the matching is updated (Rematch); on the update a device that left the tag
// goes; between updates it stays, and a device that is no longer active is skipped.
func TestSnapshotSemantics(t *testing.T) {
	f := fixture.New(t)
	ctx := context.Background()
	a := f.DeviceID
	b, _ := f.AddDevice(t, "second", "ubuntu")
	c, _ := f.AddDevice(t, "third", "ubuntu")
	f.DB.Exec("INSERT INTO device_tags (device_id, tag) VALUES (?, 'canary')", a)
	base := time.Now().UTC()
	clock := base
	at := base.Add(10 * time.Minute)

	s, err := scheduler.Put(ctx, f.DB, scheduler.Schedule{Name: "by-tag", TaskDigest: f.Tasks["lab.uptime"], RRule: daily(at),
		Rule: settings.Rule{Tags: []string{"canary"}, DeviceIDs: []string{c}}}, "user:one")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(s.Matched, []string{a}) || s.MatchedBy != "user:one" || s.MatchedAt == 0 {
		t.Fatalf("put: %+v", s)
	}
	// B joins the tag: not planned for. The listed device C is.
	f.DB.Exec("INSERT INTO device_tags (device_id, tag) VALUES (?, 'canary')", b)
	if got := tickDay(t, f, base, &clock, 0); !got[a] || !got[c] || got[b] {
		t.Fatalf("planned a=%v b=%v c=%v: B joined the tag after the snapshot and must not be planned for", got[a], got[b], got[c])
	}
	ss, _ := scheduler.List(ctx, f.DB)
	added, removed, err := scheduler.Diff(ctx, f.DB, ss[0])
	if err != nil || !slices.Equal(added, []string{b}) || len(removed) != 0 {
		t.Fatalf("diff: %v %v %v", added, removed, err)
	}
	// A leaves the tag: until the update it stays in the snapshot, and is planned for.
	f.DB.Exec("DELETE FROM device_tags WHERE device_id = ? AND tag = 'canary'", a)
	if got := tickDay(t, f, base, &clock, 1); !got[a] || got[b] {
		t.Fatalf("A (left the tag) must stay until the matching is updated: a=%v b=%v", got[a], got[b])
	}
	// An inactive device in the snapshot is skipped, and stays listed.
	f.DB.Exec("UPDATE devices SET state = 'revoked' WHERE device_id = ?", a)
	if got := tickDay(t, f, base, &clock, 2); got[a] || !got[c] {
		var le string
		f.DB.QueryRow("SELECT COALESCE(last_error,'') FROM schedules").Scan(&le)
		t.Fatalf("inactive A must be skipped: a=%v c=%v: %s", got[a], got[c], le)
	}
	ss, _ = scheduler.List(ctx, f.DB)
	if !slices.Equal(ss[0].Matched, []string{a}) {
		t.Fatalf("snapshot changed without an update: %v", ss[0].Matched)
	}
	f.DB.Exec("UPDATE devices SET state = 'active' WHERE device_id = ?", a)

	// The update: B in, A out; audited with both lists and the actor; the explicit device C is not in the snapshot.
	added, removed, err = scheduler.Rematch(ctx, f.DB, s.ID, "user:two")
	if err != nil || !slices.Equal(added, []string{b}) || !slices.Equal(removed, []string{a}) {
		t.Fatalf("rematch: %v %v %v", added, removed, err)
	}
	ss, _ = scheduler.List(ctx, f.DB)
	if !slices.Equal(ss[0].Matched, []string{b}) || ss[0].MatchedBy != "user:two" {
		t.Fatalf("after rematch: %+v", ss[0])
	}
	var actor, data string
	if err := f.DB.QueryRow("SELECT actor, data FROM audit_log WHERE action = 'schedule.rematch' ORDER BY seq DESC LIMIT 1").Scan(&actor, &data); err != nil || actor != "user:two" ||
		!strings.Contains(data, `"added":["`+b+`"]`) || !strings.Contains(data, `"removed":["`+a+`"]`) {
		t.Fatalf("audit: %q %s %v", actor, data, err)
	}
	if got := tickDay(t, f, base, &clock, 3); !got[b] || got[a] || !got[c] {
		t.Fatalf("after rematch: a=%v b=%v c=%v", got[a], got[b], got[c])
	}
	if _, _, err := scheduler.Rematch(ctx, f.DB, "00000000-0000-0000-0000-000000000000", "user:two"); !errors.Is(err, scheduler.ErrNotFound) {
		t.Fatalf("unknown schedule: %v", err)
	}
}

// "Every active device" and classes are snapshots too; a schedule of listed devices only has no matching to update;
// saving again (Put, Update) takes the snapshot afresh.
func TestSnapshotAllClassesAndListed(t *testing.T) {
	f := fixture.New(t)
	ctx := context.Background()
	a := f.DeviceID
	at := time.Now().UTC().Add(10 * time.Minute)
	all, err := scheduler.Put(ctx, f.DB, scheduler.Schedule{Name: "all", TaskDigest: f.Tasks["lab.uptime"], RRule: daily(at), Rule: settings.Rule{All: true}}, "admin:root")
	if err != nil || !slices.Equal(all.Matched, []string{a}) {
		t.Fatalf("all: %+v %v", all, err)
	}
	b, _ := f.AddDevice(t, "second", "ubuntu")
	f.DB.Exec("UPDATE devices SET classes = '[\"web\"]' WHERE device_id = ?", b)
	cls, err := scheduler.Put(ctx, f.DB, scheduler.Schedule{Name: "web", TaskDigest: f.Tasks["lab.uptime"], RRule: daily(at), Rule: settings.Rule{Classes: []string{"web"}}}, "admin:root")
	if err != nil || !slices.Equal(cls.Matched, []string{b}) {
		t.Fatalf("class: %+v %v", cls, err)
	}
	listed, err := scheduler.Put(ctx, f.DB, scheduler.Schedule{Name: "listed", TaskDigest: f.Tasks["lab.uptime"], RRule: daily(at), Rule: settings.Rule{DeviceIDs: []string{a}}}, "admin:root")
	if err != nil || len(listed.Matched) != 0 || listed.MatchedAt != 0 {
		t.Fatalf("listed: %+v %v", listed, err)
	}
	if _, _, err := scheduler.Rematch(ctx, f.DB, listed.ID, "admin:root"); !errors.Is(err, scheduler.ErrNoRuleTargets) {
		t.Fatalf("rematch of a listed-only schedule: %v", err)
	}
	// A third device: not in "all" until the update.
	d, _ := f.AddDevice(t, "third", "ubuntu")
	if got := tickDay(t, f, time.Now().UTC(), new(time.Time), 0); got[d] || got[b] || !got[a] {
		t.Fatalf("a device that joined after the snapshot got a job from 'all': %v", got)
	}
	added, removed, err := scheduler.Rematch(ctx, f.DB, all.ID, "admin:root")
	if err != nil || !slices.Equal(sorted(added), sorted([]string{b, d})) || len(removed) != 0 {
		t.Fatalf("rematch all: %v %v %v", added, removed, err)
	}
	// Saving the schedule again resolves it afresh.
	again, err := scheduler.Put(ctx, f.DB, scheduler.Schedule{Name: "web", TaskDigest: f.Tasks["lab.uptime"], RRule: daily(at), Rule: settings.Rule{Classes: []string{"web"}}}, "user:x")
	if err != nil || again.MatchedBy != "user:x" || !slices.Equal(again.Matched, []string{b}) {
		t.Fatalf("put again: %+v %v", again, err)
	}
}
