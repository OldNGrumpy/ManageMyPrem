// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package jobs_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"mmp/common/payload"
	"mmp/common/refusal"
	"mmp/server/internal/db"
	"mmp/server/internal/fixture"
	"mmp/server/internal/jobs"
)

func TestCreateAndStates(t *testing.T) {
	priv := fixture.Script("lab.priv", "true", "text")
	priv.RunAs, priv.Risk = "system", "privileged"
	f := fixture.New(t, priv)
	ctx := context.Background()

	id, digest, err := f.Creator.Create(ctx, jobs.Request{DeviceID: f.DeviceID, TaskDigest: f.Tasks["lab.uptime"], CreatedBy: "test"})
	if err != nil {
		t.Fatal(err)
	}
	var state, stored string
	f.DB.QueryRow("SELECT state, digest FROM jobs WHERE job_id = ?", id).Scan(&state, &stored)
	if state != "ready" || stored != digest {
		t.Fatalf("job row: %s %s", state, stored)
	}
	// 7.2 step 3: a privileged task needs an approval: the job waits in awaiting_approval (mode approval).
	var re *jobs.RefusedError
	pid, _, pstate, err := f.Creator.CreateWithState(ctx, jobs.Request{DeviceID: f.DeviceID, TaskDigest: f.Tasks["lab.priv"], CreatedBy: "test"})
	var mode string
	f.DB.QueryRow("SELECT mode FROM jobs WHERE job_id = ?", pid).Scan(&mode)
	if err != nil || pstate != "awaiting_approval" || mode != "approval" {
		t.Fatalf("privileged job: %v %s %s", err, pstate, mode)
	}
	// A batch (7.3): sealed with a root, one proof per job, awaiting approval.
	b, err := f.Creator.CreateBatch(ctx, jobs.BatchRequest{Request: jobs.Request{TaskDigest: f.Tasks["lab.priv"], CreatedBy: "test"}, DeviceIDs: []string{f.DeviceID}})
	if err != nil || b.Count != 1 || len(b.Root) != 71 {
		t.Fatalf("batch: %v %+v", err, b)
	}
	var proofs int
	f.DB.QueryRow("SELECT COUNT(*) FROM batch_proofs WHERE batch_id = ?", b.ID).Scan(&proofs)
	if proofs != 1 {
		t.Fatalf("batch proofs: %d", proofs)
	}
	// D31: approval-mode jobs aren't planned beyond an approval's lifetime.
	if _, _, err := f.Creator.Create(ctx, jobs.Request{DeviceID: f.DeviceID, TaskDigest: f.Tasks["lab.priv"], NotBefore: time.Now().Unix() + 2*86400, CreatedBy: "test"}); !errors.As(err, &re) || re.Code != refusal.ApprovalExpired && re.Code != refusal.Baseline {
		t.Fatalf("approval job too far ahead: %v", err)
	}
	if _, _, err := f.Creator.Create(ctx, jobs.Request{DeviceID: f.DeviceID, TaskDigest: f.Tasks["lab.uptime"], ValidityS: 90000, CreatedBy: "test"}); !errors.As(err, &re) || re.Code != refusal.Baseline {
		t.Fatalf("window over max_validity_s: %v", err)
	}
	if _, _, err := f.Creator.Create(ctx, jobs.Request{DeviceID: f.DeviceID, TaskDigest: f.Tasks["lab.uptime"], Params: map[string]any{"x": "y"}, CreatedBy: "test"}); !errors.As(err, &re) || re.Code != refusal.Params {
		t.Fatalf("unknown parameter: %v", err)
	}

	// Never backwards; final states stick.
	adv := func(to string) bool {
		var moved bool
		db.Tx(ctx, f.DB, func(tx *sql.Tx) error {
			var err error
			moved, err = jobs.Advance(ctx, tx, id, to, "", "test")
			return err
		})
		return moved
	}
	db.Tx(ctx, f.DB, func(tx *sql.Tx) error { return jobs.MarkDelivered(ctx, tx, []string{id}, time.Now().Unix()) })
	if !adv("queued") || adv("delivered") || adv("queued") || !adv("finished") || adv("failed") {
		t.Fatal("state machine")
	}

	// Sweep (R237): a delivered job past not_after + tol + 1 h is lost; a ready job past not_after expires.
	lost, _, _ := f.Creator.Create(ctx, jobs.Request{DeviceID: f.DeviceID, TaskDigest: f.Tasks["lab.uptime"], CreatedBy: "test"})
	exp, _, _ := f.Creator.Create(ctx, jobs.Request{DeviceID: f.DeviceID, TaskDigest: f.Tasks["lab.uptime"], CreatedBy: "test"})
	db.Tx(ctx, f.DB, func(tx *sql.Tx) error { return jobs.MarkDelivered(ctx, tx, []string{lost}, time.Now().Unix()) })
	n, err := jobs.Sweep(ctx, f.DB, time.Now().Unix()+3600+300+3600+1)
	if err != nil || n != 4 { // lost, expired, and the two unapproved jobs lapsed
		t.Fatalf("sweep: %d %v", n, err)
	}
	for jid, want := range map[string]string{lost: "lost", exp: "expired", id: "finished", pid: "lapsed", b.JobIDs[0]: "lapsed"} {
		f.DB.QueryRow("SELECT state FROM jobs WHERE job_id = ?", jid).Scan(&state)
		if state != want {
			t.Errorf("%s: %s, want %s", jid, state, want)
		}
	}
}

func TestParseParams(t *testing.T) {
	ml, mx := int64(8), int64(3)
	specs := map[string]payload.ParamSpec{"n": {Type: "int"}, "b": {Type: "bool"}, "s": {Type: "string", MaxLen: &ml},
		"l": {Type: "string_list", MaxItems: &mx, Items: &payload.ItemsSpec{Type: "string", MaxLen: 4}}}
	p, err := jobs.ParseParams(specs, []string{"n=3", "b=true", "s=x=y", "l=a,b"})
	if err != nil || p["n"] != int64(3) || p["b"] != true || p["s"] != "x=y" || len(p["l"].([]string)) != 2 {
		t.Fatal(p, err)
	}
	if _, err := jobs.ParseParams(specs, []string{"nope=1"}); err == nil {
		t.Fatal("unknown parameter accepted")
	}
}
