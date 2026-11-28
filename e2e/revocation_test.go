// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows

package e2e

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mmp/client/executor"
	"mmp/client/run/stub"
	"mmp/common/envelope"
	"mmp/common/ipc"
	"mmp/common/payload"
	"mmp/common/proto"
)

type revocationHarness struct {
	e        *env
	round    func(name string, export []string, keys ...string) string
	db       *sql.DB
	deviceID string
	task     string // lab.whoami digest
	keyID    map[string]string
	rollout  *rolloutHarness
	logger   *log.Logger
}

// revocationE2E is slice 8 (LLD Server 5.5, 6.1 step 5, Client 5.2): a job queued on the device before its task is
// revoked is refused by the device; a checkpoint set; the removal of a catalog signer with its anchored set, signed
// by the key that remains; a device enrolled afterwards gets the set instead of the removed signer's revocations
// and verifies the full list.
func revocationE2E(t *testing.T, h *revocationHarness) {
	e := h.e
	// A job for lab.whoami that may start only in 25 s: delivered and queued, then the task is revoked.
	out := e.run("mmp-admin", "job", "create", "--config", e.cfg, "--device", h.deviceID, "--task", h.task,
		"--param", "greeting=Late", "--not-before", fmt.Sprint(time.Now().Unix()+25))
	job := strings.Fields(out)[1]
	state := func() (string, string) {
		var s, c string
		h.db.QueryRow("SELECT state, COALESCE(refusal_code, '') FROM jobs WHERE job_id = ?", job).Scan(&s, &c)
		return s, c
	}
	deadline := time.Now().Add(20 * time.Second)
	for s, _ := state(); s != "queued" && time.Now().Before(deadline); s, _ = state() {
		time.Sleep(200 * time.Millisecond)
	}
	if s, _ := state(); s != "queued" {
		t.Fatalf("job before the revocation: %s", s)
	}
	h.round("revocation-3", []string{"revocation", "--item", "task_digest:" + h.task, "--reason", "e2e: revoked after queueing"}, "cat1")
	deadline = time.Now().Add(30 * time.Second)
	for s, _ := state(); s != "refused" && time.Now().Before(deadline); s, _ = state() {
		time.Sleep(200 * time.Millisecond)
	}
	if s, c := state(); s != "refused" || c != "E_TASK_REVOKED" {
		t.Fatalf("queued job after its task's revocation: %s %s", s, c)
	}
	if _, err := exec.Command(filepath.Join(e.bin, "mmp-admin"), "job", "create", "--config", e.cfg, "--device", h.deviceID, "--task", h.task).CombinedOutput(); err == nil {
		t.Fatal("the server created a job for a revoked task")
	}

	// Checkpoint set 1 over revocations 1–3.
	h.round("checkpoint-1", []string{"checkpoint", "--reason", "e2e"}, "cat1")

	// The next POLICY version (5 before slice 10's standingE2E, which signs one first).
	var pv int64
	h.db.QueryRow("SELECT MAX(version) FROM trust_objects WHERE type = 'POLICY'").Scan(&pv)
	pv++
	pn := fmt.Sprintf("policy-%d", pv)
	// POLICY pv removes cat1: the round carries the checkpoint set (anchored) and the CATALOG, signed by cat2.
	out = e.run("mmp-admin", "export", "policy", "--config", e.cfg, "--out", e.p(pn+".draft.json"), "--remove-key", h.keyID["cat1"])
	if !strings.Contains(out, pn+"-checkpoint-1.draft.json") || !strings.Contains(out, "import the checkpoint part(s) first") {
		t.Fatalf("removal round:\n%s", out)
	}
	cp := e.p(pn + "-checkpoint-1.draft.json")
	if rv := e.run("mmp-sign", "review", cp); !strings.Contains(rv, "checkpoint set") || !strings.Contains(rv, "nothing dropped") ||
		!strings.Contains(rv, fmt.Sprintf("judged under the round's POLICY %d", pv)) {
		t.Fatalf("checkpoint review:\n%s", rv)
	}
	if o, err := exec.Command(filepath.Join(e.bin, "mmp-sign"), "sign", "--yes", "--key", "file:"+e.p("cat1.key"), cp).CombinedOutput(); err == nil ||
		!strings.Contains(string(o), "doesn't count") {
		t.Fatalf("the removed signer signed the round's checkpoint: %v\n%s", err, o)
	}
	e.run("mmp-sign", "sign", "--yes", "--key", "file:"+e.p("cat2.key"), cp)
	e.run("mmp-sign", "sign", "--yes", "--key", "file:"+e.p("root1.key"), "--key", "file:"+e.p("root2.key"), e.p(pn+".draft.json"))
	e.run("mmp-sign", "sign", "--yes", "--key", "file:"+e.p("cat2.key"), e.p(pn+"-catalog.draft.json"))
	if o, err := exec.Command(filepath.Join(e.bin, "mmp-admin"), "import", "--config", e.cfg, e.p(pn+".env")).CombinedOutput(); err == nil ||
		!strings.Contains(string(o), "first") {
		t.Fatalf("POLICY %d before its checkpoint set: %v %s", pv, err, o)
	}
	for _, f := range []string{pn + "-checkpoint-1.env", pn + ".env", pn + "-catalog.env"} {
		e.run("mmp-admin", "import", "--config", e.cfg, e.p(f))
	}

	// A device enrolled now: /v1/work sends POLICY 1–5, then only the removal round's set (no ordinary revocation by
	// cat1, which the new POLICY no longer trusts). A fresh executor installs everything and holds the full list.
	s := h.rollout.newStub(t, "late-device")
	code, b := s.do("GET", "work?wait=0", nil)
	var wr proto.WorkResponse
	if code != 200 || json.Unmarshal(b, &wr) != nil {
		t.Fatalf("late device work: %d %s", code, b)
	}
	tf := h.rollout.tf
	x, err := executor.New(e.p("late-exec"), e.p("late-exec/executor.key"), tf, &stub.Runner{Dir: e.p("late-runs")}, h.logger)
	if err != nil {
		t.Fatal(err)
	}
	defer x.Store.Close()
	var revs []string
	for _, obj := range wr.Objects {
		o, _, _ := envelope.Open(obj, tf.InstallationID)
		if o.Env.Type == "REVOCATION" {
			var p payload.Revocation
			o.Decode(&p)
			revs = append(revs, fmt.Sprintf("checkpoint=%v seq=%d", p.Checkpoint, p.RevocationSeq))
		}
		body, _ := json.Marshal(ipc.InstallObjectReq{Envelope: obj})
		resp, err := x.Handle(h.rollout.enroll.ctx, ipc.OpInstallObject, body)
		if err != nil {
			t.Fatal(err)
		}
		// The record binds the stub's key (so its SETTINGS have no device here); tasks and config items only cat1
		// signed aren't trusted under the new POLICY (re-sign them, N167, N255).
		if r := resp.(*ipc.InstallObjectResp); !r.Installed && o.Env.Type != "DEVICE_RECORD" && o.Env.Type != "TASK" &&
			o.Env.Type != "CONFIG_ITEM" && o.Env.Type != "SETTINGS" {
			t.Fatalf("late device: %s refused %s", o.Env.Type, r.Refusal)
		}
	}
	v, _ := x.Versions()
	if strings.Join(revs, ",") != "checkpoint=true seq=3" || v.Revocation != 3 || v.Policy != pv {
		t.Fatalf("late device: revocations %v, held %+v", revs, v.Held)
	}
	var n int
	x.Store.DB.QueryRow("SELECT COUNT(*) FROM revoked_items WHERE kind = 'task_digest' AND ref = ?", h.task).Scan(&n)
	if n != 1 {
		t.Fatal("late device: lab.whoami not in its revoked list")
	}
	os.RemoveAll(e.p("late-runs"))
}
