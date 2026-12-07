// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui

import "testing"

// updatesOf's summary line for wua.* results: install counts by result, scan counts (per severity, over every update
// found) as found versus listed, and older scans without counts by their listed rows.
func TestUpdatesOfSummary(t *testing.T) {
	row := map[string]any{"title": "Update", "kb": "KB5000001", "severity": "Critical", "reboot": "may"}
	scanCounts := func(n any) map[string]any {
		return map[string]any{"critical": n, "important": int64(0), "low": int64(0), "moderate": int64(0), "unrated": int64(0)}
	}
	for _, c := range []struct {
		name string
		st   map[string]any
		want string
	}{
		{"scan without counts", map[string]any{"updates": []any{row, row}}, "2 updates listed"},
		{"scan with counts, all listed", map[string]any{"updates": []any{row, row}, "counts": scanCounts(int64(2))}, "2 updates listed"},
		{"scan with counts beyond the list", map[string]any{"updates": []any{row}, "counts": scanCounts(int64(214))},
			"214 updates found, the 1 most severe listed"},
		{"scan counts parsed as JSON numbers", map[string]any{"updates": []any{row}, "counts": scanCounts(float64(5))},
			"5 updates found, the 1 most severe listed"},
		{"empty scan with zero counts", map[string]any{"updates": []any{}, "counts": scanCounts(int64(0))}, ""},
		{"install counts", map[string]any{"updates": []any{}, "counts": map[string]any{"installed": int64(2), "failed": int64(1),
			"not_applicable": int64(0), "staged_by_os": int64(0)}}, "2 installed, 1 failed"},
		{"wsus source", map[string]any{"updates": []any{row}, "source_used": "wsus", "source_endpoint": "http://wsus.example.test:8530"},
			"1 updates listed; source: WSUS http://wsus.example.test:8530"},
	} {
		if _, got := updatesOf(c.st); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
