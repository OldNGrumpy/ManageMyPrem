// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mmp/common/payload"
	"mmp/server/internal/fixture"
	"mmp/server/internal/standingstore"
)

// standing renew makes the pending replacement of an active approval (the same scope, valid from now, the link to the
// old one), prints how an approver signs it, is audited as the admin; show and list tell about the renewal; a second
// renewal, a pending one and an unknown ID are refused with a non-zero exit.
func TestStandingRenewCLI(t *testing.T) {
	f := fixture.New(t)
	cfg := filepath.Join(t.TempDir(), "server.json")
	raw, _ := json.Marshal(map[string]any{"installation_id": f.Installation, "db": map[string]any{"dsn": f.DSN}, "trust_root_key_ids": []string{"test-root"}})
	if err := os.WriteFile(cfg, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(args string) (string, error) {
		t.Helper()
		cmd := exec.Command(os.Args[0])
		cmd.Env = append(os.Environ(), "MMP_ADMIN_AS_MAIN=1", "USER=root", "MMP_ADMIN_ARGS="+args)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	now := time.Now()
	st := &standingstore.Store{DB: f.DB, InstallationID: f.Installation}
	old, _, err := st.Create(context.Background(), payload.StandingApproval{ValidFrom: now.Add(-20 * 24 * time.Hour).Unix(), ValidUntil: now.Add(4 * 24 * time.Hour).Unix(),
		Purpose: "Nightly uptime", Tasks: []payload.StandingTask{{TaskID: "lab.uptime"}}, DeviceIDs: []string{f.DeviceID}, MaxJobsPerDevicePerDay: 2}, "admin:root")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := run("standing renew --config " + cfg + " " + old.StandingID); err == nil || !strings.Contains(out, "pending") {
		t.Fatalf("renew of an unsigned approval: %v\n%s", err, out)
	}
	f.DB.Exec("UPDATE standing_approvals SET state = 'active', approvers = JSON_ARRAY('u1') WHERE standing_id = ?", old.StandingID)
	if out, _ := run("standing list --config " + cfg); !strings.Contains(out, "(EXPIRING)") {
		t.Fatalf("list before:\n%s", out)
	}
	out, err := run("standing renew --config " + cfg + " --days 10 " + old.StandingID)
	if err != nil || !strings.Contains(out, "created (pending) as the renewal of "+old.StandingID) || !strings.Contains(out, "mmp-approve approve ") {
		t.Fatalf("renew: %v\n%s", err, out)
	}
	var id, renews, state, actor, data string
	var from, until int64
	if err := f.DB.QueryRow("SELECT standing_id, renews, state, valid_from, valid_until FROM standing_approvals WHERE renews = ?", old.StandingID).Scan(&id, &renews, &state, &from, &until); err != nil ||
		state != "pending" || until != old.SA.ValidUntil+10*86400 || from < now.Unix()-5 || from > time.Now().Unix()+5 {
		t.Fatalf("row %q %q %q %d..%d %v", id, renews, state, from, until, err)
	}
	if err := f.DB.QueryRow("SELECT actor, data FROM audit_log WHERE action = 'standing.renew' AND object_ref = ?", id).Scan(&actor, &data); err != nil || actor != "admin:root" || !strings.Contains(data, old.StandingID) {
		t.Fatalf("audit %q %s %v", actor, data, err)
	}
	if !strings.Contains(out, id) {
		t.Fatalf("output doesn't name the new approval %s:\n%s", id, out)
	}
	if out, _ := run("standing show --config " + cfg + " " + old.StandingID); !strings.Contains(out, "renewal     "+id+" (pending): sign it with mmp-approve approve "+id) {
		t.Fatalf("show old:\n%s", out)
	}
	if out, _ := run("standing show --config " + cfg + " " + id); !strings.Contains(out, "renews      "+old.StandingID) || !strings.Contains(out, "(renewal of "+old.StandingID[:8]+")") {
		t.Fatalf("show new:\n%s", out)
	}
	if out, _ := run("standing list --config " + cfg); !strings.Contains(out, "(renewal "+id+" pending)") || strings.Contains(out, "(EXPIRING)") {
		t.Fatalf("list after:\n%s", out)
	}
	if out, err := run("standing renew --config " + cfg + " " + old.StandingID); err == nil || !strings.Contains(out, "already has a renewal") {
		t.Fatalf("second renewal: %v\n%s", err, out)
	}
	if out, err := run("standing renew --config " + cfg + " --days 200 " + id); err == nil || !strings.Contains(out, "days") {
		t.Fatalf("200 days: %v\n%s", err, out)
	}
	if _, err := run("standing renew --config " + cfg + " 01a00000-0000-7000-8000-0000000000ee"); err == nil {
		t.Fatal("unknown ID renewed")
	}
}
