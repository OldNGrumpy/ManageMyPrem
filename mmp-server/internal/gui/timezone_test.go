// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui_test

import (
	"strings"
	"testing"
)

// The server time zone (config time_zone): the schedule form's default zone, shown read-only on About and on
// Groups and settings.
func TestServerTimeZone(t *testing.T) {
	sw := newSchedWorld(t)
	// Unset: UTC.
	_, body := sw.b.get("/schedules/new")
	if !strings.Contains(body, `name="tz" value="UTC"`) {
		t.Fatalf("default zone of the form:\n%s", body)
	}
	_, body = sw.b.get("/about")
	if !strings.Contains(body, "Server time zone") || !strings.Contains(body, "<td>UTC ") {
		t.Fatalf("about:\n%s", body)
	}
	sw.g.TimeZone = "Europe/Stockholm"
	_, body = sw.b.get("/schedules/new")
	if !strings.Contains(body, `name="tz" value="Europe/Stockholm"`) {
		t.Fatalf("form zone:\n%s", body)
	}
	if _, body = sw.b.get("/about"); !strings.Contains(body, "Server time zone") || !strings.Contains(body, "<td>Europe/Stockholm ") {
		t.Fatalf("about:\n%s", body)
	}
	if _, body = sw.b.get("/groups"); !strings.Contains(body, "Server time zone: <strong>Europe/Stockholm</strong>") {
		t.Fatalf("groups:\n%s", body)
	}
	// A schedule saved without a zone gets the server's; one with a zone keeps it.
	v := sw.values("no-zone")
	v.Set("tz", "")
	if resp, body := sw.b.post("/schedules/new", v, nil, false); resp.StatusCode != 303 {
		t.Fatalf("create: %d\n%s", resp.StatusCode, body)
	}
	if n := sw.count("SELECT COUNT(*) FROM schedules WHERE name = 'no-zone' AND tz = 'Europe/Stockholm'"); n != 1 {
		t.Fatal("the schedule didn't get the server's zone")
	}
	v = sw.values("own-zone")
	v.Set("tz", "America/New_York")
	sw.b.post("/schedules/new", v, nil, false)
	if n := sw.count("SELECT COUNT(*) FROM schedules WHERE name = 'own-zone' AND tz = 'America/New_York'"); n != 1 {
		t.Fatal("an explicit zone was replaced")
	}
}
