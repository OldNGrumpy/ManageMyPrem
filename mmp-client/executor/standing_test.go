// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows

package executor

import (
	"crypto/ed25519"
	"encoding/json"
	"testing"
	"time"

	"mmp/client/executor/store"
	"mmp/common/devtrust"
	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/ipc"
	"mmp/common/payload"
	"mmp/common/standing"
	"mmp/common/webauthn"
)

// Common 8.1 mode standing, D13: a change job runs under a standing approval with no per-job approval; the day's
// count rises when the job starts (not at intake), and once the quota is used up the next job is refused at start
// (E_STANDING_QUOTA). A REVOCATION of the standing_id refuses new jobs.
func TestStandingJobs(t *testing.T) {
	r := newRig(t)
	now := time.Now().Unix()
	pub := r.jobKey.Public().(ed25519.PublicKey)
	p, err := r.keys.PolicyPayload(devtrust.PolicyOpts{Version: 2, CreatedAt: now - 30, ServerTLSCAs: [][]byte{},
		JobKeys: []payload.JobKey{{KeyID: ids.Ed25519KeyID(pub), Alg: "ed25519", Pub: envelope.B64.EncodeToString(pub), NotBefore: now - 3600, NotAfter: now + 86400}}})
	if err != nil {
		t.Fatal(err)
	}
	cur, _ := store.Policy(r.x.Store.DB)
	p.ServerTLSCAs = cur.ServerTLSCAs
	p.Approvers = []webauthn.Approver{r.keys.ApproverEntry("device_record", "standing")}
	pe, _ := devtrust.Sign("POLICY", inst, p, r.keys.Root())
	if resp := r.install(pe); !resp.Installed {
		t.Fatalf("policy 2: %+v", resp)
	}
	cls := devtrust.DefaultClass()
	cls.ApprovalRequiredForChange, cls.AllowStandingApprovals = true, true
	bl, _ := r.keys.Baseline(2, now-20, map[string]payload.ClassBaseline{"lab": cls})
	if resp := r.install(bl); !resp.Installed {
		t.Fatalf("baseline: %+v", resp)
	}
	tk := script("lab.touch", "echo touched\n", "text", 30)
	tk.Risk = "change"
	td := r.catalog(1, tk)[0]

	sid := ids.NewUUIDv7()
	se, err := envelope.New("STANDING_APPROVAL", 1, inst, payload.StandingApproval{StandingID: sid, ValidFrom: now - 60, ValidUntil: now + 86400,
		Tasks: []payload.StandingTask{{TaskID: "lab.touch"}}, DeviceIDs: []string{r.device}, MaxJobsPerDevicePerDay: 1, Purpose: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.keys.Approver.SignEnvelope(se, r.keys.RPID, devtrust.ApproverOrigin); err != nil {
		t.Fatal(err)
	}
	sb, _ := se.JSON()
	submit := func() (payload.Job, *ipc.SubmitJobResp) {
		env, j := r.job(td, func(j *payload.Job) {
			j.Authorization = payload.Authorization{Mode: "standing", StandingID: sid}
			j.PolicyVersion = 2
		})
		body, _ := json.Marshal(ipc.SubmitJobReq{Job: env, Approvals: []json.RawMessage{}, Standing: sb})
		out, err := r.x.Handle(r.ctx, ipc.OpSubmitJob, body)
		if err != nil {
			t.Fatal(err)
		}
		return j, out.(*ipc.SubmitJobResp)
	}
	usage := func() int64 {
		var n int64
		r.x.Store.DB.QueryRow("SELECT count FROM standing_usage WHERE standing_id = ? AND day = ?", sid, standing.Day(time.Now().Unix())).Scan(&n)
		return n
	}
	j1, resp := submit()
	if !resp.Accepted {
		t.Fatalf("standing job refused at intake: %+v", resp)
	}
	if res := r.results(j1.JobID, "finished"); res[len(res)-1].State != "finished" {
		t.Fatalf("results %+v", res)
	}
	if usage() != 1 {
		t.Fatalf("usage %d after one started job", usage())
	}
	// Quota 1: the second is accepted at intake (counted at start, D13) and refused when it would start.
	j2, resp := submit()
	if !resp.Accepted {
		t.Fatalf("second job refused at intake: %+v", resp)
	}
	res := r.results(j2.JobID, "refused")
	if last := res[len(res)-1]; last.RefusalCode != "E_STANDING_QUOTA" {
		t.Fatalf("second job: %+v", last)
	}
	if usage() != 1 {
		t.Fatalf("a refused job was counted: %d", usage())
	}
	// Revoked: refused at intake.
	r.x.Store.DB.Exec("INSERT INTO revoked_items (kind, ref, first_seq) VALUES ('standing_id', ?, 2)", sid)
	if _, resp := submit(); resp.Accepted || resp.Refusal != "E_STANDING_EXPIRED" {
		t.Fatalf("revoked: %+v", resp)
	}
}
