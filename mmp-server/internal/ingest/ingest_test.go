// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package ingest_test

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"mmp/common/devtrust"
	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/common/proto"
	"mmp/server/internal/db"
	"mmp/server/internal/fixture"
	"mmp/server/internal/ingest"
	"mmp/server/internal/jobs"
)

func TestResults(t *testing.T) {
	f := fixture.New(t, fixture.Script("lab.text", "true", "text"))
	ctx := context.Background()
	in := &ingest.Ingester{DB: f.DB, InstallationID: f.Installation}
	id, digest, err := f.Creator.Create(ctx, jobs.Request{DeviceID: f.DeviceID, TaskDigest: f.Tasks["lab.uptime"], CreatedBy: "t"})
	if err != nil {
		t.Fatal(err)
	}
	db.Tx(ctx, f.DB, func(tx *sql.Tx) error { return jobs.MarkDelivered(ctx, tx, []string{id}, time.Now().Unix()) })
	run := ids.NewUUIDv7()
	boot := payload.Boot{ID: "b1", Time: 100}
	base := func(state string) payload.Result {
		return payload.Result{JobID: id, RunID: run, DeviceID: f.DeviceID, TaskDigest: f.Tasks["lab.uptime"], JobDigest: digest,
			Boot: boot, State: state}
	}
	exit := int64(0)
	no := false
	queued := base("queued")
	finished := base("finished")
	finished.StartedBoot, finished.ExitCode, finished.RebootRequired = &boot, &exit, &no
	finished.Stdout, finished.Structured = "up 3 days\n", map[string]any{"summary": "ok"}
	mismatch := base("failed")
	mismatch.StartedBoot, mismatch.JobDigest = &boot, "sha256:"+string(make64())
	badSchema := base("finished") // reboot_required missing (N98)
	badSchema.StartedBoot = &boot
	_, stranger, _ := ed25519.GenerateKey(nil)
	forged, _ := devtrust.Sign("RESULT", f.Installation, finished, stranger) // T32
	other := base("queued")
	other.DeviceID = "01928f3e-0000-7000-8000-0000000000dd"

	items := []json.RawMessage{
		f.Sign(t, "RESULT", queued), f.Sign(t, "RESULT", finished), f.Sign(t, "RESULT", finished), // duplicate acked again
		f.Sign(t, "RESULT", mismatch), f.Sign(t, "RESULT", badSchema), forged, f.Sign(t, "RESULT", other),
	}
	resp, err := in.Results(ctx, f.DeviceID, items)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Acked) != 4 || len(resp.Rejected) != 3 || resp.Rejected[0].Index != 4 || resp.Rejected[1].Index != 5 || resp.Rejected[2].Index != 6 {
		t.Fatalf("acks: %+v", resp)
	}
	var state string
	var n, q int
	f.DB.QueryRow("SELECT state FROM jobs WHERE job_id = ?", id).Scan(&state)
	f.DB.QueryRow("SELECT COUNT(*) FROM job_results WHERE job_id = ?", id).Scan(&n)
	f.DB.QueryRow("SELECT COUNT(*) FROM results_quarantine WHERE job_id = ? AND reason = 'job_mismatch'", id).Scan(&q)
	if state != "finished" || n != 2 || q != 1 {
		t.Fatalf("state %s, %d results, %d quarantined", state, n, q)
	}
	var valid sql.NullBool
	f.DB.QueryRow("SELECT structured_valid FROM job_results WHERE job_id = ? AND state = 'finished'", id).Scan(&valid)
	if !valid.Valid || !valid.Bool {
		t.Fatal("structured_valid")
	}
	// A late queued RESULT doesn't move the job back (5.6).
	if _, err := in.Results(ctx, f.DeviceID, []json.RawMessage{f.Sign(t, "RESULT", queued)}); err != nil {
		t.Fatal(err)
	}
	f.DB.QueryRow("SELECT state FROM jobs WHERE job_id = ?", id).Scan(&state)
	if state != "finished" {
		t.Fatalf("moved backwards to %s", state)
	}
	// A text-format script with structured is refused (R210).
	tid, tdig, _ := f.Creator.Create(ctx, jobs.Request{DeviceID: f.DeviceID, TaskDigest: f.Tasks["lab.text"], CreatedBy: "t"})
	tr := payload.Result{JobID: tid, RunID: run, DeviceID: f.DeviceID, TaskDigest: f.Tasks["lab.text"], JobDigest: tdig, Boot: boot,
		StartedBoot: &boot, State: "finished", ExitCode: &exit, RebootRequired: &no, Structured: map[string]any{}}
	resp, _ = in.Results(ctx, f.DeviceID, []json.RawMessage{f.Sign(t, "RESULT", tr)})
	if len(resp.Acked) != 0 {
		t.Fatal("structured in a text-format RESULT accepted")
	}
}

func make64() []byte {
	b := make([]byte, 64)
	for i := range b {
		b[i] = 'a'
	}
	return b
}

func TestHeartbeat(t *testing.T) {
	f := fixture.New(t)
	ctx := context.Background()
	in := &ingest.Ingester{DB: f.DB, InstallationID: f.Installation}
	id, _, _ := f.Creator.Create(ctx, jobs.Request{DeviceID: f.DeviceID, TaskDigest: f.Tasks["lab.uptime"], CreatedBy: "t"})
	db.Tx(ctx, f.DB, func(tx *sql.Tx) error { return jobs.MarkDelivered(ctx, tx, []string{id}, time.Now().Unix()) })
	pub := f.ExecutorPriv.Public().(ed25519.PublicKey)
	now := time.Now().Unix()
	status := func(seq int64) json.RawMessage {
		return f.Sign(t, "STATUS", payload.Status{DeviceID: f.DeviceID, Seq: seq, ClientVersion: "t",
			ExecutorKey: payload.StatusKey{KeyID: ids.Ed25519KeyID(pub), Alg: "ed25519"}, QueuedJobs: payload.QueuedJobs{Count: 1, IDs: []string{id}},
			ExecutorTime: now, TimeSync: payload.TimeSync{Source: "chrony", Synchronized: true}, Held: payload.Held{Policy: 1},
			Boot: payload.Boot{ID: "b", Time: 1}, Warnings: []string{}, KeyStorage: "software"})
	}
	req := &proto.HeartbeatRequest{AgentVersion: "t", Protocol: 1, AgentTime: now, LastRTTMs: 40, Status: status(1)}
	if err := in.Heartbeat(ctx, f.DeviceID, req, now); err != nil {
		t.Fatal(err)
	}
	if err := in.Heartbeat(ctx, f.DeviceID, req, now); !errors.Is(err, ingest.ErrStaleStatus) {
		t.Fatalf("same seq: %v", err)
	}
	var state, held string
	var drift sql.NullInt64
	f.DB.QueryRow("SELECT state FROM jobs WHERE job_id = ?", id).Scan(&state)
	f.DB.QueryRow("SELECT held, drift_s FROM devices WHERE device_id = ?", f.DeviceID).Scan(&held, &drift)
	if state != "queued" || !drift.Valid || drift.Int64 != 0 {
		t.Fatalf("reconcile (D27) or drift: %s %v", state, drift)
	}
	req.Protocol = 9
	var rej *ingest.RejectError
	if err := in.Heartbeat(ctx, f.DeviceID, req, now); !errors.As(err, &rej) {
		t.Fatalf("protocol 9: %v", err)
	}
}

// N145: STATUS.intake_rejected moves the matching job to refused once, raises one alert per job and audits an
// unmatched digest; repeats in later STATUS change nothing, and a later RESULT doesn't move the job back.
func TestIntakeRejected(t *testing.T) {
	f := fixture.New(t)
	ctx := context.Background()
	in := &ingest.Ingester{DB: f.DB, InstallationID: f.Installation}
	id, digest, _ := f.Creator.Create(ctx, jobs.Request{DeviceID: f.DeviceID, TaskDigest: f.Tasks["lab.uptime"], CreatedBy: "t"})
	db.Tx(ctx, f.DB, func(tx *sql.Tx) error { return jobs.MarkDelivered(ctx, tx, []string{id}, time.Now().Unix()) })
	pub := f.ExecutorPriv.Public().(ed25519.PublicKey)
	now := time.Now().Unix()
	unmatched := "sha256:" + string(make64())
	hb := func(seq int64) {
		st := f.Sign(t, "STATUS", payload.Status{DeviceID: f.DeviceID, Seq: seq, ClientVersion: "t",
			ExecutorKey: payload.StatusKey{KeyID: ids.Ed25519KeyID(pub), Alg: "ed25519"}, QueuedJobs: payload.QueuedJobs{IDs: []string{}},
			ExecutorTime: now, TimeSync: payload.TimeSync{Source: "chrony", Synchronized: true}, Boot: payload.Boot{ID: "b", Time: 1},
			Warnings: []string{}, KeyStorage: "software", IntakeRejected: []payload.IntakeRejection{
				{Digest: digest, Code: "E_SIG_JOB", At: now - 5}, {Digest: unmatched, Code: "E_ENVELOPE", At: now - 4}}})
		if err := in.Heartbeat(ctx, f.DeviceID, &proto.HeartbeatRequest{AgentVersion: "t", Protocol: 1, AgentTime: now, Status: st}, now); err != nil {
			t.Fatal(err)
		}
	}
	hb(1)
	hb(2) // the same entries again
	var state, code string
	var alertsN, matched, unmatchedN int
	f.DB.QueryRow("SELECT state, refusal_code FROM jobs WHERE job_id = ?", id).Scan(&state, &code)
	f.DB.QueryRow("SELECT COUNT(*) FROM alerts WHERE kind = 'job_rejected_by_device' AND object_ref = ?", id).Scan(&alertsN)
	f.DB.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'job.intake_rejected' AND object_ref = ?", id).Scan(&matched)
	f.DB.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'job.intake_rejected_unmatched' AND object_ref = ?", unmatched).Scan(&unmatchedN)
	if state != "refused" || code != "E_SIG_JOB" || alertsN != 1 || matched != 1 || unmatchedN != 1 {
		t.Fatalf("state %s %s, %d alerts, %d/%d audit rows", state, code, alertsN, matched, unmatchedN)
	}
	// A RESULT for that job later (it can only be a different, authenticated delivery) doesn't move it back.
	boot := payload.Boot{ID: "b1", Time: 100}
	exit, no := int64(0), false
	fin := payload.Result{JobID: id, RunID: ids.NewUUIDv7(), DeviceID: f.DeviceID, TaskDigest: f.Tasks["lab.uptime"], JobDigest: digest,
		Boot: boot, StartedBoot: &boot, State: "finished", ExitCode: &exit, RebootRequired: &no}
	if resp, _ := in.Results(ctx, f.DeviceID, []json.RawMessage{f.Sign(t, "RESULT", fin)}); len(resp.Acked) != 1 {
		t.Fatalf("late RESULT not stored: %+v", resp)
	}
	f.DB.QueryRow("SELECT state FROM jobs WHERE job_id = ?", id).Scan(&state)
	if state != "refused" {
		t.Fatalf("moved back to %s", state)
	}
}

func TestUpdateServerAlertRef(t *testing.T) {
	scan := func(src, ep any, reason string, ups ...any) map[string]any {
		m := map[string]any{"source_used": src, "source_endpoint": ep, "updates": ups}
		if reason != "" {
			m["reason"] = reason
		}
		return m
	}
	for _, c := range []struct {
		name, action string
		s            any
		ref          string
		ok           bool
	}{
		{"wsus", "wua.scan", scan("wsus", "http://wsus.lan:8530", "update_server_unavailable"), "http://wsus.lan:8530", true},
		{"wsus unknown", "wua.scan", scan("wsus", nil, "update_server_unavailable"), "wsus:unknown", true},
		{"mmp on a wsus device (N128)", "wua.install", scan("mu", nil, "update_server_unavailable"), "mu", true},
		{"source not established", "wua.scan", scan(nil, nil, "update_server_unavailable"), "unknown", true},
		{"per update", "wua.install", scan("wu", nil, "", map[string]any{"reason": "update_server_unavailable"}), "wu", true},
		{"timeout", "wua.scan", scan("wu", nil, "timeout"), "", false},
		{"ok", "wua.scan", scan("wu", nil, ""), "", false},
		{"other action", "health.collect", scan("wu", nil, "update_server_unavailable"), "", false},
	} {
		ref, ok := ingest.UpdateServerAlertRef(c.action, c.s)
		if ref != c.ref || ok != c.ok {
			t.Errorf("%s: %q %v", c.name, ref, ok)
		}
	}
}

// TestHealthInventory: POST /v1/health and /v1/inventory intake (5.6, Common 5.13, R164): only a newer HEALTH seq
// replaces health_latest, an older or repeated one is acked without being stored; INVENTORY duplicates, full
// replacement, deltas on the stored seq, need_full otherwise, a conflicting digest rejected.
func TestHealthInventory(t *testing.T) {
	f := fixture.New(t)
	ctx := context.Background()
	in := &ingest.Ingester{DB: f.DB, InstallationID: f.Installation}
	boot := payload.Boot{ID: "b1", Time: 100}
	cpu := int64(5)
	h := func(seq, at int64) json.RawMessage {
		return f.Sign(t, "HEALTH", payload.Health{DeviceID: f.DeviceID, Seq: seq, CollectedAt: at, Boot: boot, CPUPercent: &cpu,
			Memory: payload.Memory{TotalBytes: 10, AvailableBytes: 5}, Disks: []payload.Disk{}, UptimeS: 1,
			Services: []payload.ServiceActive{{Name: "mmp-agent", Active: true}}, TimeSync: payload.TimeSync{Source: "chrony", Synchronized: true}})
	}
	_, stranger, _ := ed25519.GenerateKey(nil)
	forged, _ := devtrust.Sign("HEALTH", f.Installation, payload.Health{DeviceID: f.DeviceID, Seq: 9}, stranger)
	resp, err := in.Health(ctx, f.DeviceID, []json.RawMessage{h(2, 200), h(1, 150), h(2, 200), forged})
	if err != nil || len(resp.AckedSeqs) != 3 || len(resp.Rejected) != 1 {
		t.Fatalf("health: %v %+v", err, resp)
	}
	var seq, at int64
	f.DB.QueryRow("SELECT seq, collected_at FROM health_latest WHERE device_id = ?", f.DeviceID).Scan(&seq, &at)
	if seq != 2 || at != 200 {
		t.Fatalf("health_latest %d %d", seq, at)
	}
	inv := func(seq int64, kind string, base *int64, qfe ...string) []byte {
		return f.Sign(t, "INVENTORY", payload.Inventory{DeviceID: f.DeviceID, Seq: seq, Kind: kind, BaseSeq: base, CollectedAt: 100 + seq,
			Boot: boot, Sections: map[string]any{"updates": map[string]any{"qfe": append([]string{}, qfe...)}, "os": map[string]any{"name": "x"}}})
	}
	b := func(n int64) *int64 { return &n }
	full := inv(3, "full", nil, "KB1")
	steps := []struct {
		env  []byte
		want error
	}{
		{inv(2, "delta", b(1)), ingest.ErrNeedFull}, // no stored inventory
		{full, nil}, {full, nil}, // duplicate
		{inv(3, "full", nil, "KB9"), &ingest.RejectError{}},
		{inv(5, "delta", b(4)), ingest.ErrNeedFull}, // base isn't the stored seq
		{f.Sign(t, "INVENTORY", payload.Inventory{DeviceID: f.DeviceID, Seq: 4, Kind: "delta", BaseSeq: b(3), CollectedAt: 104, Boot: boot,
			Sections: map[string]any{"updates": map[string]any{"qfe": []string{"KB1", "KB2"}}}}), nil},
		{inv(2, "full", nil), ingest.ErrNeedFull}, // older full
	}
	for i, s := range steps {
		_, err := in.Inventory(ctx, f.DeviceID, s.env)
		var re *ingest.RejectError
		switch {
		case s.want == nil && err != nil, s.want == ingest.ErrNeedFull && !errors.Is(err, ingest.ErrNeedFull):
			t.Fatalf("step %d: %v", i, err)
		case s.want != nil && s.want != ingest.ErrNeedFull && !errors.As(err, &re):
			t.Fatalf("step %d: %v, want a rejection", i, err)
		}
	}
	var sections string
	f.DB.QueryRow("SELECT seq, sections FROM inventory_latest WHERE device_id = ?", f.DeviceID).Scan(&seq, &sections)
	if seq != 4 || !strings.Contains(sections, `"KB2"`) || !strings.Contains(sections, `"os"`) {
		t.Fatalf("inventory_latest %d %s", seq, sections)
	}
}

// TestRebootFailure: a system.reboot result with a reason raises reboot_failed (N224); other actions don't.
func TestRebootFailure(t *testing.T) {
	for _, c := range []struct {
		action string
		s      any
		want   string
		ok     bool
	}{
		{"system.reboot", map[string]any{"reason": "not_rebooted"}, "not_rebooted", true},
		{"system.reboot", map[string]any{"reason": "refused_by_os"}, "refused_by_os", true},
		{"system.reboot", map[string]any{"boot_after": map[string]any{}}, "", false},
		{"system.reboot", nil, "", false},
		{"wua.scan", map[string]any{"reason": "timeout"}, "", false},
	} {
		if got, ok := ingest.RebootFailure(c.action, c.s); ok != c.ok || ok && got != c.want {
			t.Errorf("%s %v: %q %v", c.action, c.s, got, ok)
		}
	}
}

// Slice 8: a device that reports W_REVOCATION_FORK (HLD R183) raises one revocation_fork alert.
func TestRevocationForkAlert(t *testing.T) {
	f := fixture.New(t)
	ctx := context.Background()
	in := &ingest.Ingester{DB: f.DB, InstallationID: f.Installation}
	pub := f.ExecutorPriv.Public().(ed25519.PublicKey)
	now := time.Now().Unix()
	for seq := int64(1); seq <= 2; seq++ {
		st := f.Sign(t, "STATUS", payload.Status{DeviceID: f.DeviceID, Seq: seq, ClientVersion: "t",
			ExecutorKey: payload.StatusKey{KeyID: ids.Ed25519KeyID(pub), Alg: "ed25519"}, QueuedJobs: payload.QueuedJobs{IDs: []string{}},
			ExecutorTime: now, TimeSync: payload.TimeSync{Source: "chrony", Synchronized: true}, Boot: payload.Boot{ID: "b", Time: 1},
			Held: payload.Held{Policy: 1, Revocation: 4}, Warnings: []string{"W_REVOCATION_FORK"}, KeyStorage: "software"})
		if err := in.Heartbeat(ctx, f.DeviceID, &proto.HeartbeatRequest{AgentVersion: "t", Protocol: 1, AgentTime: now, Status: st}, now); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	f.DB.QueryRow("SELECT COUNT(*) FROM alerts WHERE kind = 'revocation_fork' AND device_id = ?", f.DeviceID).Scan(&n)
	if n != 1 {
		t.Fatalf("%d revocation_fork alerts", n)
	}
}
