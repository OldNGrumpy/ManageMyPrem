// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package ingest_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"mmp/common/devtrust"
	"mmp/common/payload"
	"mmp/server/internal/fixture"
	"mmp/server/internal/ingest"
)

// LLD Server 5.6 POST /v1/logs (Common 5.13, R129, R147, V6): stored by identity whatever the order, a duplicate acked,
// another digest for a stored seq rejected and audited, a forged batch rejected; dropped counters raise logs_dropped;
// gaps from log_retired_seq + 1; retention raises log_retired_seq before pruning, and a replay at or below it is acked
// as expired, not stored again.
func TestLogs(t *testing.T) {
	f := fixture.New(t)
	ctx := context.Background()
	in := &ingest.Ingester{DB: f.DB, InstallationID: f.Installation}
	set := "sha256:" + strings.Repeat("ab", 32)
	batch := func(seq int64, msg string, dropped int64) json.RawMessage {
		return f.Sign(t, "LOGBATCH", payload.LogBatch{DeviceID: f.DeviceID, Seq: seq, FilterSet: set, Dropped: dropped,
			Entries: []payload.LogEntry{{TS: 1795450000 + seq, Source: "journald", Level: "error", Message: msg, Fields: map[string]string{"unit": "sshd.service"}}}})
	}
	_, stranger, _ := ed25519.GenerateKey(nil)
	forged, _ := devtrust.Sign("LOGBATCH", f.Installation, payload.LogBatch{DeviceID: f.DeviceID, Seq: 9, FilterSet: set, Entries: []payload.LogEntry{}}, stranger)
	resp, err := in.Logs(ctx, f.DeviceID, []json.RawMessage{batch(2, "two", 0), batch(1, "one", 0), batch(2, "two", 0), batch(4, "four", 3),
		batch(1, "one, changed", 0), forged})
	if err != nil {
		t.Fatal(err)
	}
	if got := jsonOf(resp.AckedSeqs); got != "[2,1,2,4]" || len(resp.Rejected) != 2 {
		t.Fatalf("acks %v rejected %+v", resp.AckedSeqs, resp.Rejected)
	}
	var n, audits, alerts int
	f.DB.QueryRow("SELECT COUNT(*) FROM log_entries WHERE device_id = ?", f.DeviceID).Scan(&n)
	f.DB.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'logs.digest_mismatch'").Scan(&audits)
	f.DB.QueryRow("SELECT COUNT(*) FROM alerts WHERE kind = 'logs_dropped' AND device_id = ?", f.DeviceID).Scan(&alerts)
	if n != 3 || audits != 1 || alerts != 1 {
		t.Fatalf("%d entries, %d audits, %d alerts", n, audits, alerts)
	}
	gaps, top, err := ingest.Gaps(ctx, f.DB, f.DeviceID, 10)
	if err != nil || top != 4 || len(gaps) != 1 || gaps[0] != 3 {
		t.Fatalf("gaps %v top %d %v", gaps, top, err)
	}
	// Retention: everything is older than -1 h; log_retired_seq becomes 4, entries and batches go.
	removed, err := ingest.PruneLogs(ctx, f.DB, -time.Hour, 100)
	if err != nil || removed != 3 {
		t.Fatalf("prune: %d %v", removed, err)
	}
	var retired int64
	f.DB.QueryRow("SELECT log_retired_seq FROM devices WHERE device_id = ?", f.DeviceID).Scan(&retired)
	f.DB.QueryRow("SELECT COUNT(*) FROM log_entries WHERE device_id = ?", f.DeviceID).Scan(&n)
	if retired != 4 || n != 0 {
		t.Fatalf("retired %d, %d entries left", retired, n)
	}
	// A replay of seq 2 and a never-seen seq 3 at or below the retired seq: acked as expired, not stored.
	resp, err = in.Logs(ctx, f.DeviceID, []json.RawMessage{batch(2, "two", 0), batch(3, "three", 0), batch(5, "five", 0)})
	f.DB.QueryRow("SELECT COUNT(*) FROM log_entries WHERE device_id = ?", f.DeviceID).Scan(&n)
	if err != nil || len(resp.AckedSeqs) != 3 || n != 1 {
		t.Fatalf("after retention: %v %+v, %d entries", err, resp, n)
	}
	if gaps, _, _ := ingest.Gaps(ctx, f.DB, f.DeviceID, 10); len(gaps) != 0 {
		t.Fatalf("gaps after retention %v", gaps)
	}
	// Another device's batch on this device's connection is refused.
	other := f.Sign(t, "LOGBATCH", payload.LogBatch{DeviceID: "01928f3e-0000-7000-8000-0000000000ff", Seq: 6, FilterSet: set, Entries: []payload.LogEntry{}})
	if resp, _ := in.Logs(ctx, f.DeviceID, []json.RawMessage{other}); len(resp.Rejected) != 1 || !strings.Contains(resp.Rejected[0].Error, "E_DEVICE") {
		t.Fatalf("other device: %+v", resp)
	}
}

func jsonOf(v any) string { b, _ := json.Marshal(v); return string(b) }
