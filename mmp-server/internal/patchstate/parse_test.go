// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package patchstate

import (
	"database/sql"
	"testing"
	"time"
)

func rows(sevs ...any) []any {
	out := []any{}
	for _, s := range sevs {
		out = append(out, map[string]any{"update_id": "00000000-0000-4000-8000-000000000000", "kb": nil, "title": "t", "severity": s,
			"categories": []any{}, "size": int64(0), "reboot": "never"})
	}
	return out
}

func pkgs(sec ...bool) []any {
	out := []any{}
	for _, s := range sec {
		out = append(out, map[string]any{"name": "p", "to": "2", "security": s})
	}
	return out
}

// TestParseScan: totals from counts when present (the scan result's counts member, Part A of the patch-status
// change), else from the listed rows; exact only fails for a truncated list without counts. The intake tests can't
// post a result with counts until the schema allows the member, so the with-counts path is covered here.
func TestParseScan(t *testing.T) {
	nn := func(v int64) sql.NullInt64 { return sql.NullInt64{Int64: v, Valid: true} }
	for _, c := range []struct {
		name         string
		action       string
		s            map[string]any
		crit, sec    sql.NullInt64
		other, total int64
		exact        bool
		listed       int
	}{
		{"wua rows", "wua.scan", map[string]any{"truncated": false, "updates": rows("Critical", "Important", "Moderate", "Low", nil)},
			nn(1), nn(3), 1, 5, true, 5},
		{"wua truncated without counts", "wua.scan", map[string]any{"truncated": true, "updates": rows("Critical", nil)},
			nn(1), nn(0), 1, 2, false, 2},
		{"wua counts", "wua.scan", map[string]any{"truncated": true, "updates": rows("Critical", nil), "counts": map[string]any{
			"critical": int64(40), "important": int64(100), "moderate": int64(30), "low": int64(4), "unrated": int64(40)}},
			nn(40), nn(134), 40, 214, true, 2},
		{"wua failed scan counts", "wua.scan", map[string]any{"truncated": false, "updates": []any{}, "counts": map[string]any{
			"critical": int64(0), "important": int64(0), "moderate": int64(0), "low": int64(0), "unrated": int64(0)}},
			nn(0), nn(0), 0, 0, true, 0},
		{"pkg rows", "pkg.list_updates", map[string]any{"security_known": true, "truncated": false, "updates": pkgs(true, false, false)},
			sql.NullInt64{}, nn(1), 2, 3, true, 3},
		{"pkg unknown", "pkg.list_updates", map[string]any{"security_known": false, "truncated": false, "updates": pkgs(true, false)},
			sql.NullInt64{}, sql.NullInt64{}, 2, 2, true, 2},
		{"pkg counts", "pkg.list_updates", map[string]any{"security_known": true, "truncated": true, "updates": pkgs(true),
			"counts": map[string]any{"security": int64(12), "other": int64(600)}}, sql.NullInt64{}, nn(12), 600, 612, true, 1},
		{"pkg counts unknown", "pkg.list_updates", map[string]any{"security_known": false, "truncated": true, "updates": pkgs(false),
			"counts": map[string]any{"security": int64(0), "other": int64(700)}}, sql.NullInt64{}, sql.NullInt64{}, 700, 700, true, 1},
		{"pkg truncated without counts", "pkg.list_updates", map[string]any{"security_known": true, "truncated": true, "updates": pkgs(true)},
			sql.NullInt64{}, nn(1), 0, 1, false, 1},
	} {
		sc, err := parseScan(c.action, c.s)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if sc.critical != c.crit || sc.security != c.sec || sc.other != c.other || sc.total != c.total || sc.exact != c.exact || len(sc.rows) != c.listed {
			t.Errorf("%s: %+v", c.name, sc)
		}
	}
	if _, err := parseScan("wua.scan", map[string]any{}); err == nil {
		t.Error("no updates list accepted")
	}
}

// TestStatusOf: the precedence of StatusOf.
func TestStatusOf(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	i := func(v int64) *int64 { return &v }
	f := false
	scan := func(age int64, crit, sec *int64, total int64) *Scan {
		return &Scan{ScannedAt: now.Unix() - age, Critical: crit, Security: sec, Total: total}
	}
	for _, c := range []struct {
		name   string
		r      DeviceRow
		status string
	}{
		{"never scanned", DeviceRow{RebootPending: true}, StatusNeverScanned},
		{"too old beats critical", DeviceRow{Scan: scan(DefaultScanMaxAge+1, i(5), i(5), 10)}, StatusScanTooOld},
		{"exactly the max age", DeviceRow{Scan: scan(DefaultScanMaxAge, i(0), i(0), 0)}, StatusUpToDate},
		{"critical beats security and restart", DeviceRow{RebootPending: true, Scan: scan(60, i(1), i(3), 4)}, StatusMissingCritical},
		{"security", DeviceRow{RebootPending: true, Scan: scan(60, i(0), i(3), 3)}, StatusMissingSecurity},
		{"linux security", DeviceRow{Scan: scan(60, nil, i(2), 9)}, StatusMissingSecurity},
		{"restart beats unknown", DeviceRow{RebootPending: true, Scan: &Scan{ScannedAt: now.Unix(), Total: 4, SecurityKnown: &f}}, StatusRestartPending},
		{"unknown", DeviceRow{Scan: &Scan{ScannedAt: now.Unix(), Other: 4, Total: 4, SecurityKnown: &f}}, StatusUnknown},
		{"unknown but nothing pending", DeviceRow{Scan: &Scan{ScannedAt: now.Unix(), SecurityKnown: &f}}, StatusUpToDate},
		{"only other updates", DeviceRow{Scan: scan(60, i(0), i(0), 7)}, StatusUpToDate},
		{"up to date", DeviceRow{Scan: scan(60, i(0), i(0), 0)}, StatusUpToDate},
	} {
		if got := StatusOf(&c.r, now, DefaultScanMaxAge); got != c.status {
			t.Errorf("%s: %s, want %s", c.name, got, c.status)
		}
	}
}

// TestParseClassification: the classification member of a current client's row is taken as is; an older client's row
// gets it from the English category names (the first in the order of Classifications); a localized or missing name
// gives NULL. It never changes the counts.
func TestParseClassification(t *testing.T) {
	row := func(cats []any, class any) map[string]any {
		m := map[string]any{"update_id": "00000000-0000-4000-8000-000000000000", "kb": nil, "title": "t", "severity": nil,
			"categories": cats, "size": int64(0), "reboot": "never"}
		if class != nil {
			m["classification"] = class
		}
		return m
	}
	for _, c := range []struct {
		name string
		row  map[string]any
		want sql.NullString
	}{
		{"new client", row([]any{"Säkerhetsuppdateringar", "Windows 10"}, "security"), sql.NullString{String: "security", Valid: true}},
		{"new client other", row([]any{}, "other"), sql.NullString{String: "other", Valid: true}},
		{"new client wins over the names", row([]any{"Update Rollups"}, "definition"), sql.NullString{String: "definition", Valid: true}},
		{"old client, English name", row([]any{"EU Browser Choice Update-For Europe Only", "Update Rollups", "Windows Server 2016"}, nil),
			sql.NullString{String: ClassUpdateRollup, Valid: true}},
		{"old client, two names: Classifications order", row([]any{"Updates", "Critical Updates"}, nil),
			sql.NullString{String: ClassCritical, Valid: true}},
		{"old client, definition", row([]any{"Definition Updates", "Microsoft Defender Antivirus"}, nil),
			sql.NullString{String: ClassDefinition, Valid: true}},
		{"old client, localized name", row([]any{"Säkerhetsuppdateringar", "Windows 10"}, nil), sql.NullString{}},
		{"old client, product only", row([]any{"Windows Updates"}, nil), sql.NullString{}},
		{"old client, no categories", row([]any{}, nil), sql.NullString{}},
		{"unknown key: from the names", row([]any{"Drivers"}, "bogus"), sql.NullString{String: ClassDrivers, Valid: true}},
	} {
		sc, err := parseScan("wua.scan", map[string]any{"truncated": false, "updates": []any{c.row}})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := sc.rows[0].class; got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
		if sc.other != 1 || sc.total != 1 || sc.critical.Int64 != 0 || sc.security.Int64 != 0 {
			t.Errorf("%s: counts changed: %+v", c.name, sc)
		}
	}
	for _, k := range Classifications {
		if ClassificationLabel(k) == "" {
			t.Errorf("no label for %s", k)
		}
		if k != ClassOther && classFromName[ClassificationLabel(k)] != k {
			t.Errorf("%s: its label doesn't map back", k)
		}
	}
	sc, _ := parseScan("pkg.list_updates", map[string]any{"security_known": true, "truncated": false, "updates": pkgs(true)})
	if sc.rows[0].class.Valid {
		t.Error("pkg row with a classification")
	}
}
