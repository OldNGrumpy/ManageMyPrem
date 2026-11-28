// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows

package e2e

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"mmp/client/executor"
	"mmp/client/executor/store"
	"mmp/common/proto"
)

// recoveryE2E (slice 10 C, LLD Server 11.4, Common 10.4, N247): the database goes back to a dump taken before a
// POLICY, a BASELINE and a CATALOG with a new config item that the device already holds, and before a job finished.
// mmp-admin restore: logs and enrollment answer 503, work answers only send_held_objects, the real agent uploads the
// executor's held objects, results are quarantined. Finish refuses while the CATALOG's item is missing; after the item
// is re-imported from the signer's archive and reconciled, finish promotes the quarantined result (the job ends
// finished), moves the other non-final jobs to unknown, and normal mode returns.
func recoveryE2E(t *testing.T, e *env, round func(string, []string, ...string) string, x *executor.Executor, db *sql.DB, dsn string,
	deviceID, taskDigest string, rh *rolloutHarness) {
	t.Helper()
	cfg, err := mysql.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	host, port, _ := strings.Cut(cfg.Addr, ":")
	dbArgs := []string{"-h" + host, "-P" + port, "-u" + cfg.User, "-p" + cfg.Passwd}
	stub := rh.newStub(t, "recovery-stub") // exists in the dump
	// A job that runs only after the restore: its finished RESULT arrives in recovery mode.
	out := e.run("mmp-admin", "job", "create", "--config", e.cfg, "--device", deviceID, "--task", taskDigest, "--param", "greeting=Restore",
		"--not-before", itoa(time.Now().Unix()+100))
	lateJob := strings.Fields(out)[1]
	deadline := time.Now().Add(30 * time.Second)
	for state := ""; state != "queued" && time.Now().Before(deadline); time.Sleep(300 * time.Millisecond) {
		db.QueryRow("SELECT state FROM jobs WHERE job_id = ?", lateJob).Scan(&state)
	}
	dump := e.p("before-restore.sql")
	d, err := exec.Command("mysqldump", append(dbArgs, "--single-transaction", cfg.DBName)...).Output()
	if err != nil {
		t.Fatalf("mysqldump: %v", err)
	}
	os.WriteFile(dump, d, 0o600)

	// After the dump: POLICY, BASELINE, a config item and a CATALOG the device installs.
	round("policy-rec", []string{"policy", "--approval-max-age", "80000"}, "root1", "root2")
	round("baseline-rec", []string{"baseline", "--class", "lab=" + e.p("lab-class-standing.json")}, "root1", "root2")
	item := round("cfg-rec", []string{"config-item", "--kind", "log_filters", "--item-id", "lab.logs.rec", "--version", "1", "--body-file", e.p("logs.json")}, "cat1")
	round("catalog-rec", []string{"catalog", "--add", item}, "cat1")
	deadline = time.Now().Add(60 * time.Second)
	for {
		v, _ := x.Versions()
		p, _ := store.Policy(x.Store.DB)
		var dbCat int64
		db.QueryRow("SELECT MAX(version) FROM trust_objects WHERE type = 'CATALOG'").Scan(&dbCat)
		if p != nil && v.Catalog == dbCat && v.Baseline > 0 {
			var dbPol, dbBl int64
			db.QueryRow("SELECT MAX(version) FROM trust_objects WHERE type = 'POLICY'").Scan(&dbPol)
			db.QueryRow("SELECT MAX(version) FROM trust_objects WHERE type = 'BASELINE'").Scan(&dbBl)
			if v.Policy == dbPol && v.Baseline == dbBl {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("the device never held the new objects: %+v", v)
		}
		time.Sleep(300 * time.Millisecond)
	}
	held, _ := x.Versions()

	// The restore.
	cmd := exec.Command("mysql", append(dbArgs, cfg.DBName)...)
	in, _ := os.Open(dump)
	cmd.Stdin = in
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("restore: %v %s", err, out)
	}
	in.Close()
	e.run("mmp-server", "migrate", "--config", e.cfg)
	if out := e.run("mmp-admin", "restore", "--config", e.cfg, "--note", "e2e dump"); !strings.Contains(out, "recovery mode") {
		t.Fatalf("restore: %s", out)
	}
	time.Sleep(2500 * time.Millisecond) // the agent API's cached flag
	if code, _ := stub.do("POST", "logs", proto.LogsRequest{Batches: []json.RawMessage{}}); code != http.StatusServiceUnavailable {
		t.Fatalf("logs in recovery: %d", code)
	}
	if code, b := stub.do("GET", "work?wait=0&policy=1&baseline=1&record=1&catalog=1&revocation=0", nil); code != 200 || !strings.Contains(string(b), `"send_held_objects":true`) ||
		strings.Contains(string(b), `"job"`) {
		t.Fatalf("work in recovery: %d %s", code, b)
	}
	if code, body := rh.enroll.raw(t, "POST", "enroll", map[string]any{}, ""); code != http.StatusServiceUnavailable {
		t.Fatalf("enrollment in recovery: %d %s", code, body)
	}
	// The real agent uploads its executor's held objects; the late job's result is quarantined.
	deadline = time.Now().Add(150 * time.Second)
	var uploaded, quarantined int
	for (uploaded == 0 || quarantined == 0) && time.Now().Before(deadline) {
		time.Sleep(500 * time.Millisecond)
		db.QueryRow("SELECT COUNT(*) FROM recovery_devices WHERE device_id = ?", deviceID).Scan(&uploaded)
		db.QueryRow("SELECT COUNT(*) FROM results_quarantine WHERE job_id = ? AND reason = 'recovery' AND state = 'finished'", lateJob).Scan(&quarantined)
	}
	if uploaded == 0 || quarantined == 0 {
		t.Fatalf("recovery: uploaded %d, quarantined %d", uploaded, quarantined)
	}
	status := e.run("mmp-admin", "recovery", "status", "--config", e.cfg)
	if !strings.Contains(status, "RECOVERY MODE since "+time.Now().UTC().Format("2006-01-02")) || !strings.Contains(status, "MISSING") || !strings.Contains(status, "CATALOG") {
		t.Fatalf("status before the item:\n%s", status)
	}
	if out, err := exec.Command(e.bin+"/mmp-admin", "recovery", "finish", "--config", e.cfg, "--accept-partial").CombinedOutput(); err == nil ||
		!strings.Contains(string(out), "CATALOG") {
		t.Fatalf("finish with a CATALOG missing: %v %s", err, out)
	}
	// The item from the signer's archive, then a reconcile pass.
	e.run("mmp-admin", "import", "--config", e.cfg, e.p("cfg-rec.env"))
	if out := e.run("mmp-admin", "recovery", "reconcile", "--config", e.cfg); !strings.Contains(out, "the DB holds every version the devices reported") {
		t.Fatalf("reconcile:\n%s", out)
	}
	var dbPol, dbBl, dbCat int64
	db.QueryRow("SELECT MAX(version) FROM trust_objects WHERE type = 'POLICY'").Scan(&dbPol)
	db.QueryRow("SELECT MAX(version) FROM trust_objects WHERE type = 'BASELINE'").Scan(&dbBl)
	db.QueryRow("SELECT MAX(version) FROM trust_objects WHERE type = 'CATALOG'").Scan(&dbCat)
	var by string
	db.QueryRow("SELECT imported_by FROM trust_objects WHERE type = 'POLICY' AND version = ?", dbPol).Scan(&by)
	if dbPol != held.Policy || dbBl != held.Baseline || dbCat != held.Catalog || by != "device:"+deviceID {
		t.Fatalf("after reconcile: DB %d/%d/%d imported by %q, device held %+v", dbPol, dbBl, dbCat, by, held)
	}
	out = e.run("mmp-admin", "recovery", "finish", "--config", e.cfg, "--accept-partial")
	if !strings.Contains(out, "recovery finished") || strings.Contains(out, " 0 quarantined results promoted") {
		t.Fatalf("finish: %s", out)
	}
	if show := e.run("mmp-admin", "job", "show", "--config", e.cfg, lateJob); !strings.Contains(show, "state finished") {
		t.Fatalf("late job after recovery:\n%s", show)
	}
	var nonFinal int
	db.QueryRow(`SELECT COUNT(*) FROM jobs WHERE state IN ('draft','awaiting_approval','ready','delivered','queued','cancel_pending')
		AND created_at < (SELECT finished_at FROM recovery_state WHERE id = 1)`).Scan(&nonFinal)
	if nonFinal != 0 {
		t.Fatalf("%d non-final jobs after finish", nonFinal)
	}
	time.Sleep(2500 * time.Millisecond)
	if code, _ := stub.do("POST", "logs", proto.LogsRequest{Batches: []json.RawMessage{}}); code != 200 {
		t.Fatalf("logs after recovery: %d", code)
	}
	t.Logf("recovery: %s", strings.TrimSpace(out))
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }
