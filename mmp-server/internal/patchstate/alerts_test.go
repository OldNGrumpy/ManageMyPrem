// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package patchstate_test

import (
	"strings"
	"testing"
	"time"

	"mmp/server/internal/patchstate"
)

type alertRow struct{ kind, severity, device, state, text string }

func (e *env) alertRows(kinds ...string) []alertRow {
	e.t.Helper()
	rows, err := e.f.DB.Query(`SELECT kind, severity, COALESCE(device_id, ''), state, COALESCE(JSON_UNQUOTE(JSON_EXTRACT(data, '$.text')), '')
		FROM alerts WHERE kind IN ('scan_too_old', 'missing_critical') ORDER BY alert_id`)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	var out []alertRow
	for rows.Next() {
		var a alertRow
		if err := rows.Scan(&a.kind, &a.severity, &a.device, &a.state, &a.text); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, a)
	}
	return out
}

// TestPatchAlerts: one alert when a device enters missing_critical or scan_too_old, none while it stays, the alert is
// resolved when the device leaves and a new one is raised when it enters again.
func TestPatchAlerts(t *testing.T) {
	e := newEnv(t)
	clock := time.Unix(e.now, 0)
	a := &patchstate.Alerter{DB: e.f.DB, Now: func() time.Time { return clock }}
	tick := func(wantRaised, wantResolved int) {
		t.Helper()
		r, x, err := a.Tick(e.ctx)
		if err != nil || r != wantRaised || x != wantResolved {
			t.Fatalf("tick: raised %d resolved %d (%v), want %d and %d", r, x, err, wantRaised, wantResolved)
		}
	}
	// Nothing scanned: never_scanned has no alert.
	tick(0, 0)
	e.result("lab.wua.scan", e.win, "finished", e.now-3000, wuaScan(false, wuRow(1, "Critical"), wuRow(2, nil)))
	e.result("lab.pkg.list", e.lin, "finished", e.now-3000, pkgList(true, pkgRow("openssl", true)))
	tick(1, 0) // WIN11-HOST misses a critical update; the Linux device only a security one
	tick(0, 0) // not again
	rows := e.alertRows()
	if len(rows) != 1 || rows[0].kind != "missing_critical" || rows[0].severity != "critical" || rows[0].device != e.win || rows[0].state != "open" ||
		!strings.Contains(rows[0].text, "WIN11-HOST: 1 critical security and 0 security updates missing (2 in all)") || !strings.Contains(rows[0].text, "last scan "+time.Unix(e.now-3000, 0).UTC().Format("2006-01-02 15:04 UTC")) {
		t.Fatalf("alert: %+v", rows)
	}
	// Acknowledged is still the same episode.
	if _, err := e.f.DB.Exec("UPDATE alerts SET state = 'acknowledged' WHERE kind = 'missing_critical'"); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(time.Minute)
	tick(0, 0)
	// The critical update is installed: the next scan finds none, the alert is resolved.
	e.result("lab.wua.scan", e.win, "finished", e.now-2000, wuaScan(false, wuRow(2, nil)))
	clock = clock.Add(time.Minute)
	tick(0, 1)
	if rows = e.alertRows(); len(rows) != 1 || rows[0].state != "resolved" {
		t.Fatalf("after resolve: %+v", rows)
	}
	tick(0, 0)
	// It misses a critical update again: a new alert.
	e.result("lab.wua.scan", e.win, "finished", e.now-1000, wuaScan(false, wuRow(3, "Critical")))
	clock = clock.Add(time.Minute)
	tick(1, 0)
	tick(0, 0)
	if rows = e.alertRows(); len(rows) != 2 || rows[0].state != "resolved" || rows[1].state != "open" {
		t.Fatalf("after re-entry: %+v", rows)
	}
	// Ten days on, both scans are too old: scan_too_old for both devices. The critical alert stays open: the stale
	// scan still lists the critical update and nothing shows it was installed.
	clock = time.Unix(e.now, 0).Add(10 * 24 * time.Hour)
	tick(2, 0)
	tick(0, 0)
	open := 0
	for _, r := range e.alertRows() {
		if r.kind == "missing_critical" && r.state == "open" {
			open++
		}
	}
	if open != 1 {
		t.Fatalf("%d open missing_critical alerts while the scan is too old, want 1", open)
	}
	n := 0
	for _, r := range e.alertRows() {
		if r.kind != "scan_too_old" {
			continue
		}
		n++
		if r.severity != "warning" || r.state != "open" || !strings.Contains(r.text, "last scan ") || !strings.Contains(r.text, "more than 3 days ago") ||
			(r.device == e.win && !strings.HasPrefix(r.text, "WIN11-HOST: ")) {
			t.Errorf("scan_too_old alert %+v", r)
		}
	}
	if n != 2 {
		t.Fatalf("%d scan_too_old alerts, want 2", n)
	}
	// A fresh scan without the critical update is the evidence: the critical alert and the device's scan_too_old
	// alert are resolved.
	e.result("lab.wua.scan", e.win, "finished", clock.Unix()-60, wuaScan(false, wuRow(2, nil)))
	clock = clock.Add(time.Minute)
	tick(0, 2)
	for _, r := range e.alertRows() {
		if r.device == e.win && r.state != "resolved" {
			t.Errorf("after a fresh scan: %+v", r)
		}
	}
	// A retired device's alerts are resolved.
	if _, err := e.f.DB.Exec("UPDATE devices SET state = 'retired' WHERE device_id = ?", e.lin); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(time.Minute)
	tick(0, 1)
}
