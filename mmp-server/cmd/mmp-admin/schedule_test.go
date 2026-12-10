// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"mmp/server/internal/fixture"
)

// The test binary doubles as mmp-admin: a child run with MMP_ADMIN_AS_MAIN set runs main.
func TestMain(m *testing.M) {
	if os.Getenv("MMP_ADMIN_AS_MAIN") != "" {
		os.Args = append([]string{"mmp-admin"}, strings.Fields(os.Getenv("MMP_ADMIN_ARGS"))...)
		main()
		return
	}
	os.Exit(m.Run())
}

// schedule put resolves the --tag/--class/--all targets to a list stored with the schedule; schedule rematch prints
// what it added and removed and stores the new list, audited as the admin; show and list tell how the list stands.
func TestScheduleSnapshotCLI(t *testing.T) {
	f := fixture.New(t)
	b, _ := f.AddDevice(t, "second", "ubuntu")
	cfg := filepath.Join(t.TempDir(), "server.json")
	raw, _ := json.Marshal(map[string]any{"installation_id": f.Installation, "db": map[string]any{"dsn": f.DSN}, "trust_root_key_ids": []string{"test-root"}})
	if err := os.WriteFile(cfg, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(args string) string {
		t.Helper()
		cmd := exec.Command(os.Args[0])
		cmd.Env = append(os.Environ(), "MMP_ADMIN_AS_MAIN=1", "USER=root", "MMP_ADMIN_ARGS="+args)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("mmp-admin %s: %v\n%s", args, err, out)
		}
		return string(out)
	}
	f.DB.Exec("INSERT INTO device_tags (device_id, tag) VALUES (?, 'canary')", f.DeviceID)
	out := run("schedule put --config " + cfg + " --name by-tag --task " + f.Tasks["lab.uptime"] + " --rrule FREQ=MONTHLY;BYMONTHDAY=-1;BYHOUR=2 --tag canary")
	if !strings.Contains(out, "saved") || !strings.Contains(out, "matched 1 device(s)") || !strings.Contains(out, "schedule rematch by-tag") {
		t.Fatalf("put:\n%s", out)
	}
	var js, by string
	f.DB.QueryRow("SELECT matched_devices, matched_by FROM schedules WHERE name = 'by-tag'").Scan(&js, &by)
	if !strings.Contains(js, f.DeviceID) || strings.Contains(js, b) || by != "admin:root" {
		t.Fatalf("stored: %s by %s", js, by)
	}
	// Another device joins the tag: list and show say so; the schedule doesn't plan for it until the rematch.
	f.DB.Exec("INSERT INTO device_tags (device_id, tag) VALUES (?, 'canary')", b)
	if out := run("schedule list --config " + cfg); !strings.Contains(out, "[1 matched, 1 new matching]") {
		t.Fatalf("list:\n%s", out)
	}
	if out := run("schedule show --config " + cfg + " by-tag"); !strings.Contains(out, "1 device(s) matched") || !strings.Contains(out, "+1 new / -0 no longer matching") {
		t.Fatalf("show:\n%s", out)
	}
	out = run("schedule rematch --config " + cfg + " by-tag")
	if !strings.Contains(out, "1 device(s) added, 0 removed, 2 in the list now") || !strings.Contains(out, "+ "+b+" second") {
		t.Fatalf("rematch:\n%s", out)
	}
	var actor, data string
	if err := f.DB.QueryRow("SELECT actor, data FROM audit_log WHERE action = 'schedule.rematch'").Scan(&actor, &data); err != nil || actor != "admin:root" || !strings.Contains(data, b) {
		t.Fatalf("audit: %q %s %v", actor, data, err)
	}
	// A device leaves the tag; the rematch removes it (by ID this time).
	f.DB.Exec("DELETE FROM device_tags WHERE device_id = ?", f.DeviceID)
	var id string
	f.DB.QueryRow("SELECT schedule_id FROM schedules WHERE name = 'by-tag'").Scan(&id)
	if out := run("schedule rematch --config " + cfg + " " + id); !strings.Contains(out, "0 device(s) added, 1 removed, 1 in the list now") || !strings.Contains(out, "- "+f.DeviceID) {
		t.Fatalf("rematch 2:\n%s", out)
	}
	// Devices only: nothing to match.
	run("schedule put --config " + cfg + " --name listed --task " + f.Tasks["lab.uptime"] + " --rrule FREQ=DAILY --device-id " + f.DeviceID)
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "MMP_ADMIN_AS_MAIN=1", "USER=root", "MMP_ADMIN_ARGS=schedule rematch --config "+cfg+" listed")
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "no matching to update") {
		t.Fatalf("rematch of a listed-only schedule: %v\n%s", err, out)
	}
}
