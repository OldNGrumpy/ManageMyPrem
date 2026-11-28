// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows

package executor

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"mmp/client/executor/ipcsrv"
	"mmp/common/devtrust"
	"mmp/common/ids"
	"mmp/common/ipc"
	"mmp/common/payload"
)

func (r *rig) sendCancel(c payload.Cancel, key ed25519.PrivateKey) (*ipc.CancelJobResp, error) {
	r.t.Helper()
	if c.IssuedAt == 0 {
		c.IssuedAt = time.Now().Unix()
	}
	if c.DeviceID == "" {
		c.DeviceID = r.device
	}
	env, err := devtrust.Sign("CANCEL", inst, c, key)
	if err != nil {
		r.t.Fatal(err)
	}
	body, _ := json.Marshal(ipc.CancelJobReq{Envelope: env})
	out, err := r.x.Handle(r.ctx, ipc.OpCancelJob, body)
	if err != nil {
		return nil, err
	}
	return out.(*ipc.CancelJobResp), nil
}

func (r *rig) journalState(id string) string {
	var s string
	r.x.Store.DB.QueryRow("SELECT state FROM jobs WHERE job_id = ?", id).Scan(&s)
	return s
}

func opCode(err error) string {
	var oe *ipcsrv.OpError
	if errors.As(err, &oe) {
		return oe.Code
	}
	return ""
}

// Common 5.12, R136, R148 (LLD Client 5.4, 5.5; N296): a CANCEL signed by the server job key cancels a queued job
// with a signed RESULT cancelled; a started job is answered "started" and finishes with its own RESULT and none for
// the cancel; an unknown job is answered "unknown"; a second CANCEL changes nothing. A CANCEL with another key, for
// another device, from the future or of another type is refused as a whole.
func TestCancel(t *testing.T) {
	r := newRig(t)
	td := r.catalog(1, script("lab.wait", "sleep 2\necho done\n", "text", 30))[0]
	now := time.Now().Unix()
	later, jl := r.job(td, func(j *payload.Job) { j.NotBefore, j.NotAfter = now+300, now+900 })
	if resp := r.submit(later); !resp.Accepted || resp.State != "queued" {
		t.Fatalf("queued job: %+v", resp)
	}
	runNow, jr := r.job(td, nil)
	if resp := r.submit(runNow); !resp.Accepted {
		t.Fatalf("running job: %+v", resp)
	}
	deadline := time.Now().Add(10 * time.Second)
	for r.journalState(jr.JobID) != "started" && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}

	// Refused as a whole: nothing changes.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	for name, c := range map[string]struct {
		c    payload.Cancel
		key  ed25519.PrivateKey
		code string
	}{
		"other key":    {payload.Cancel{JobIDs: []string{jl.JobID}}, other, "E_SIG_THRESHOLD"},
		"other device": {payload.Cancel{DeviceID: ids.NewUUIDv7(), JobIDs: []string{jl.JobID}}, r.jobKey, "E_DEVICE"},
		"future":       {payload.Cancel{JobIDs: []string{jl.JobID}, IssuedAt: now + 3600}, r.jobKey, "E_CLOCK"},
	} {
		if _, err := r.sendCancel(c.c, c.key); opCode(err) != c.code {
			t.Fatalf("%s: %v, want %s", name, err, c.code)
		}
	}
	if s := r.journalState(jl.JobID); s != "queued" {
		t.Fatalf("a refused CANCEL changed the job: %s", s)
	}
	body, _ := json.Marshal(ipc.CancelJobReq{Envelope: later}) // a JOB envelope
	if _, err := r.x.Handle(r.ctx, ipc.OpCancelJob, body); opCode(err) != "E_ENVELOPE" {
		t.Fatalf("JOB as CANCEL: %v", err)
	}

	unknown := ids.NewUUIDv7()
	resp, err := r.sendCancel(payload.Cancel{JobIDs: []string{jl.JobID, jr.JobID, unknown}}, r.jobKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Cancelled) != 1 || resp.Cancelled[0] != jl.JobID || len(resp.NotCancelled) != 2 ||
		resp.NotCancelled[0] != (ipc.NotCancelled{JobID: jr.JobID, State: "started"}) || resp.NotCancelled[1] != (ipc.NotCancelled{JobID: unknown, State: "unknown"}) {
		t.Fatalf("cancel: %+v", resp)
	}
	if res := r.results(jl.JobID, "cancelled"); len(res) != 2 || res[0].State != "queued" || res[1].State != "cancelled" {
		t.Fatalf("queued job's RESULTs: %+v", res)
	}
	// R148: the started job finishes normally, with no RESULT for the cancel.
	if res := r.results(jr.JobID, "finished"); res[len(res)-1].State != "finished" {
		t.Fatalf("started job's RESULTs: %+v", res)
	}
	for _, x := range r.results(jr.JobID, "finished") {
		if x.State == "cancelled" {
			t.Fatal("a RESULT cancelled for a started job")
		}
	}
	// Again: nothing new.
	resp, err = r.sendCancel(payload.Cancel{JobIDs: []string{jl.JobID}}, r.jobKey)
	if err != nil || len(resp.Cancelled) != 0 || resp.NotCancelled[0].State != "cancelled" {
		t.Fatalf("second cancel: %+v %v", resp, err)
	}
	if res := r.results(jl.JobID, "cancelled"); len(res) != 2 {
		t.Fatalf("second cancel emitted a RESULT: %+v", res)
	}
}

// R136 (Client test 11, shortened): a CANCEL racing the start of a due job ends in exactly one of cancelled or
// started, never both and never neither.
func TestCancelRace(t *testing.T) {
	r := newRig(t)
	td := r.catalog(1, script("lab.quick", "echo hi\n", "text", 30))[0]
	var cancelled, started int
	for i := 0; i < 40; i++ {
		env, j := r.job(td, nil)
		if resp := r.submit(env); !resp.Accepted {
			t.Fatalf("submit: %+v", resp)
		}
		resp, err := r.sendCancel(payload.Cancel{JobIDs: []string{j.JobID}}, r.jobKey)
		if err != nil {
			t.Fatal(err)
		}
		if len(resp.Cancelled) == 1 {
			cancelled++
			res := r.results(j.JobID, "cancelled")
			if res[len(res)-1].State != "cancelled" || r.journalState(j.JobID) != "cancelled" {
				t.Fatalf("cancelled but %+v / %s", res, r.journalState(j.JobID))
			}
			continue
		}
		started++
		if len(resp.NotCancelled) != 1 || resp.NotCancelled[0].State == "queued" || resp.NotCancelled[0].State == "unknown" {
			t.Fatalf("not cancelled: %+v", resp)
		}
		for _, x := range r.results(j.JobID, "finished") {
			if x.State == "cancelled" {
				t.Fatalf("job %s both started and cancelled", j.JobID)
			}
		}
	}
	t.Logf("race: %d cancelled, %d started first", cancelled, started)
}
