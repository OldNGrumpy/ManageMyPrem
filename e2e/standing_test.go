// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows

package e2e

import (
	"database/sql"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"mmp/client/executor"
	"mmp/client/executor/store"
)

// standingE2E (slice 10, N172; LLD Server 7.6, 9.1, 9.2; Common 5.10, 8.1): in hardened mode a standing approval
// needs two distinct approvers through mmp-approve; its jobs then run with no per-job approval, the server refuses
// jobs beyond the daily quota, a schedule creates one job per occurrence and device (once), a rollout runs under it
// without a ring approval, and a local revoke stops new jobs at once.
func standingE2E(t *testing.T, e *env, round func(string, []string, ...string) string, approve func(string, ...string) (string, error),
	x *executor.Executor, db *sql.DB, deviceID, touchDigest string, approverKey map[string]string, waitState func(string, ...string) string) {
	t.Helper()
	// POLICY 5: alice and bob may sign standing approvals; BASELINE: the lab class allows them.
	round("policy-5", []string{"policy", "--approver-credential", approverKey["alice"] + "=approve,request,device_record,standing",
		"--approver-credential", approverKey["bob"] + "=approve,request,standing"}, "root1", "root2")
	os.WriteFile(e.p("lab-class-standing.json"), []byte(strings.Replace(labClass, `"allow_standing_approvals":false`, `"allow_standing_approvals":true`, 1)), 0o644)
	round("baseline-standing", []string{"baseline", "--class", "lab=" + e.p("lab-class-standing.json")}, "root1", "root2")
	deadline := time.Now().Add(30 * time.Second)
	for {
		p, _ := store.Policy(x.Store.DB)
		b, _ := store.Baseline(x.Store.DB)
		if p != nil && p.PolicyVersion >= 5 && b != nil && b.Classes["lab"].AllowStandingApprovals {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the device never held POLICY 5 and the standing baseline")
		}
		time.Sleep(300 * time.Millisecond)
	}

	create := func(name string, max int) string {
		t.Helper()
		f := e.p(name + ".json")
		os.WriteFile(f, []byte(fmt.Sprintf(`{"tasks":[{"task_id":"lab.touch"}],"device_ids":[%q],"max_jobs_per_device_per_day":%d,"purpose":%q}`,
			deviceID, max, name)), 0o644)
		out := e.run("mmp-admin", "standing", "create", "--config", e.cfg, "--file", f, "--days", "7")
		if !strings.Contains(out, "created (pending)") {
			t.Fatalf("standing create: %s", out)
		}
		return strings.Fields(strings.SplitN(out, "standing approval ", 2)[1])[0]
	}
	sid := create("e2e-standing", 2)
	// mmp-approve list: a header row, and the draft with its purpose as the description (N298).
	if out, err := approve("alice", "list"); err != nil || !regexp.MustCompile(`(?m)^KIND +ID +JOBS +APPROVALS +BY +DESCRIPTION$`).MatchString(out) || !regexp.MustCompile(`(?m)^standing_approval +`+sid+` +- +0 +admin:\S* +e2e-standing$`).MatchString(out) {
		t.Fatalf("mmp-approve list: %v\n%s", err, out)
	}
	if out, err := approve("alice", "show", sid); err != nil || !strings.Contains(out, "STANDING APPROVAL: jobs below run WITHOUT a further approval") ||
		!strings.Contains(out, "SIGNATURES  0 of 2 distinct approvers") {
		t.Fatalf("mmp-approve show: %v\n%s", err, out)
	}
	if out, err := approve("alice", "approve", "--yes", sid); err != nil || !strings.Contains(out, "still waiting") {
		t.Fatalf("alice signs: %v\n%s", err, out)
	}
	if out, err := approve("alice", "approve", "--yes", sid); err == nil || !strings.Contains(out, "already signed") {
		t.Fatalf("alice twice: %v\n%s", err, out)
	}
	// A job under a standing approval that isn't active yet is refused by the server.
	if out, err := exec.Command(filepath.Join(e.bin, "mmp-admin"), "job", "create", "--config", e.cfg, "--device", deviceID, "--task", touchDigest,
		"--standing", sid).CombinedOutput(); err == nil || !strings.Contains(string(out), "E_STANDING_NOMATCH") {
		t.Fatalf("pending standing approval used: %v %s", err, out)
	}
	if out, err := approve("bob", "approve", "--yes", sid); err != nil || !strings.Contains(out, "active, its jobs need no further approval") {
		t.Fatalf("bob signs: %v\n%s", err, out)
	}

	// Two jobs run without any approval; the third of the day is refused by the server (E_STANDING_QUOTA).
	for i := range 2 {
		out := e.run("mmp-admin", "job", "create", "--config", e.cfg, "--device", deviceID, "--task", touchDigest, "--standing", sid)
		if !strings.Contains(out, "created (ready)") {
			t.Fatalf("standing job %d: %s", i, out)
		}
		job := strings.Fields(out)[1]
		if show := waitState(job, "finished", "failed", "refused"); !strings.Contains(show, "state finished") {
			t.Fatalf("standing job %d:\n%s", i, show)
		}
	}
	if out, err := exec.Command(filepath.Join(e.bin, "mmp-admin"), "job", "create", "--config", e.cfg, "--device", deviceID, "--task", touchDigest,
		"--standing", sid).CombinedOutput(); err == nil || !strings.Contains(string(out), "E_STANDING_QUOTA") {
		t.Fatalf("third job of the day: %v %s", err, out)
	}
	var used int
	x.Store.DB.QueryRow("SELECT COALESCE(SUM(count), 0) FROM standing_usage WHERE standing_id = ?", sid).Scan(&used)
	if used != 2 {
		t.Fatalf("executor standing_usage %d, want 2", used)
	}
	if out := e.run("mmp-admin", "standing", "show", "--config", e.cfg, sid); !strings.Contains(out, "active") || !strings.Contains(out, " 2 of 2") {
		t.Fatalf("standing show:\n%s", out)
	}

	// A schedule under the standing approval: one job per occurrence and device inside the 3-day horizon (today's is
	// over quota and reported), and a second run creates nothing new.
	h := time.Now().UTC().Add(2 * time.Hour).Hour()
	e.run("mmp-admin", "schedule", "put", "--config", e.cfg, "--name", "e2e-touch", "--task", touchDigest, "--rrule",
		fmt.Sprintf("FREQ=DAILY;BYHOUR=%d", h), "--device-id", deviceID, "--standing", sid, "--validity", "1800")
	out := e.run("mmp-admin", "schedule", "run", "--config", e.cfg)
	var n int
	fmt.Sscanf(out, "%d jobs created", &n)
	var sched int
	db.QueryRow("SELECT COUNT(*) FROM jobs WHERE origin = 'schedule' AND mode = 'standing' AND standing_id = ? AND state = 'ready'", sid).Scan(&sched)
	if n < 2 || sched != n {
		t.Fatalf("schedule run: %s (%d standing jobs in the DB)", out, sched)
	}
	if out := e.run("mmp-admin", "schedule", "run", "--config", e.cfg); !strings.HasPrefix(out, "0 jobs created") {
		t.Fatalf("second schedule run: %s", out)
	}
	if out := e.run("mmp-admin", "schedule", "list", "--config", e.cfg); !strings.HasPrefix(out, "NAME") || !strings.Contains(out, "e2e-touch") ||
		!strings.Contains(out, fmt.Sprintf("daily at %02d:00 UTC", h)) || !strings.Contains(out, sid+" (active)") ||
		(time.Now().UTC().Hour() < h && !strings.Contains(out, "E_STANDING_QUOTA")) {
		t.Fatalf("schedule list:\n%s", out)
	}
	// N298: schedule show (next five, its jobs), standing list (a row per approval) and show (signers, schedule, usage).
	if out := e.run("mmp-admin", "schedule", "show", "--config", e.cfg, "e2e-touch"); strings.Count(out, " UTC (") != 5 ||
		!strings.Contains(out, "jobs it created") || strings.Count(out, "(schedule)") != n {
		t.Fatalf("schedule show:\n%s", out)
	}
	if out := e.run("mmp-admin", "standing", "list", "--config", e.cfg); !strings.HasPrefix(out, "ID") ||
		!regexp.MustCompile(sid+` +active +2 of 2 +2 of 2 `).MatchString(out) {
		t.Fatalf("standing list:\n%s", out)
	}
	if out := e.run("mmp-admin", "standing", "list", "--config", e.cfg, "--state", "revoked"); !strings.Contains(out, "no standing approvals") {
		t.Fatalf("standing list --state revoked:\n%s", out)
	}
	if out := e.run("mmp-admin", "standing", "show", "--config", e.cfg, sid); strings.Count(out, "  signed by   ") != 2 ||
		!strings.Contains(out, "schedule    e2e-touch") || !strings.Contains(out, "param_constraints") {
		t.Fatalf("standing show:\n%s", out)
	}
	e.run("mmp-admin", "schedule", "delete", "--config", e.cfg, "e2e-touch")
	db.Exec("UPDATE jobs SET state = 'cancelled' WHERE origin = 'schedule' AND standing_id = ?", sid)

	// A rollout under a second standing approval: ring 0's job runs with no batch approval.
	sid2 := create("e2e-rollout", 5)
	approve("alice", "approve", "--yes", sid2)
	approve("bob", "approve", "--yes", sid2)
	out = e.run("mmp-admin", "rollout", "create", "--config", e.cfg, "--name", "e2e-standing", "--task", touchDigest, "--device-id", deviceID,
		"--authorization", "standing", "--standing", sid2, "--validity", "1800")
	rid := strings.Fields(out)[1]
	var rjob, rmode string
	deadline = time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) && rjob == "" {
		time.Sleep(300 * time.Millisecond)
		db.QueryRow("SELECT COALESCE(job_id, '') FROM rollout_devices WHERE rollout_id = ?", rid).Scan(&rjob)
	}
	db.QueryRow("SELECT mode FROM jobs WHERE job_id = ?", rjob).Scan(&rmode)
	if rjob == "" || rmode != "standing" {
		t.Fatalf("rollout %s: job %q mode %q", rid, rjob, rmode)
	}
	if show := waitState(rjob, "finished", "failed", "refused"); !strings.Contains(show, "state finished") {
		t.Fatalf("rollout job:\n%s", show)
	}
	if out := e.run("mmp-admin", "rollout", "show", "--config", e.cfg, rid); !strings.Contains(out, "authorization standing") {
		t.Fatalf("rollout show:\n%s", out)
	}

	// A local revoke: no new jobs at once.
	e.run("mmp-admin", "standing", "revoke", "--config", e.cfg, sid2)
	if out, err := exec.Command(filepath.Join(e.bin, "mmp-admin"), "job", "create", "--config", e.cfg, "--device", deviceID, "--task", touchDigest,
		"--standing", sid2).CombinedOutput(); err == nil || !strings.Contains(string(out), "E_STANDING_EXPIRED") {
		t.Fatalf("revoked standing approval used: %v %s", err, out)
	}
}
