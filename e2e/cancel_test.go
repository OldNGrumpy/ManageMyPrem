// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows

package e2e

import (
	"database/sql"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// cancelE2E (N296, LLD Server 7.7, Common 5.12): a job awaiting approval is cancelled at once; a job the real
// executor holds queued (not_before in the future) gets a CANCEL through /v1/work and ends cancelled by the
// executor's signed RESULT; a batch cancel cancels its jobs and the batch; each is audited with the reason.
func cancelE2E(t *testing.T, e *env, db *sql.DB, deviceID, readDigest, changeDigest string, waitState func(string, ...string) string) {
	t.Helper()
	out := e.run("mmp-admin", "job", "create", "--config", e.cfg, "--device", deviceID, "--task", changeDigest)
	waiting := strings.Fields(out)[1]
	if out := e.run("mmp-admin", "job", "cancel", "--config", e.cfg, "--reason", "e2e: not needed", waiting); !strings.Contains(out, "awaiting_approval -> cancelled") {
		t.Fatalf("cancel awaiting: %s", out)
	}
	if show := e.run("mmp-admin", "job", "show", "--config", e.cfg, waiting); !strings.Contains(show, "state cancelled") || !strings.Contains(show, "cancelled by admin:") {
		t.Fatalf("cancelled job:\n%s", show)
	}

	out = e.run("mmp-admin", "job", "create", "--config", e.cfg, "--device", deviceID, "--task", readDigest, "--not-before", itoa(time.Now().Unix()+600))
	queued := strings.Fields(out)[1]
	waitState(queued, "queued")
	out = e.run("mmp-admin", "job", "cancel", "--config", e.cfg, "--reason", "e2e: wrong time", queued)
	if !strings.Contains(out, "queued -> cancel_pending (CANCEL ") {
		t.Fatalf("cancel queued: %s", out)
	}
	if show := waitState(queued, "cancelled", "finished", "failed"); !strings.Contains(show, "state cancelled") || !strings.Contains(show, "RESULT cancelled") {
		t.Fatalf("queued job after CANCEL:\n%s", show)
	}
	var audited int
	db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action = 'job.state' AND object_ref IN (?, ?) AND JSON_UNQUOTE(JSON_EXTRACT(data, '$.reason')) LIKE 'e2e:%'`,
		waiting, queued).Scan(&audited)
	if audited != 2 {
		t.Fatalf("%d audited cancels", audited)
	}
	// Cancelling it again changes nothing.
	if out := e.run("mmp-admin", "job", "cancel", "--config", e.cfg, queued); !strings.Contains(out, "cancelled unchanged: already final") {
		t.Fatalf("again: %s", out)
	}

	out = e.run("mmp-admin", "batch", "create", "--config", e.cfg, "--task", changeDigest, "--device-id", deviceID)
	batch := strings.Fields(out)[1]
	if out := e.run("mmp-admin", "batch", "cancel", "--config", e.cfg, "--reason", "e2e", batch); !strings.Contains(out, "batch "+batch+" cancelled") ||
		!strings.Contains(out, "awaiting_approval -> cancelled") {
		t.Fatalf("batch cancel: %s", out)
	}
	var bs string
	db.QueryRow("SELECT state FROM batches WHERE batch_id = ?", batch).Scan(&bs)
	if bs != "cancelled" {
		t.Fatalf("batch %s", bs)
	}
	if out, err := exec.Command(filepath.Join(e.bin, "mmp-admin"), "job", "cancel", "--config", e.cfg, "01a00000-0000-7000-8000-000000000000").CombinedOutput(); err == nil ||
		!strings.Contains(string(out), "no such job") {
		t.Fatalf("unknown job: %v %s", err, out)
	}
}
