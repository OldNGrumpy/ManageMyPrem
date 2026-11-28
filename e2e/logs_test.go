// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows

package e2e

import (
	"context"
	"strings"
	"testing"
	"time"

	"mmp/client/executor"
	"mmp/client/logs"
	"mmp/common/payload"
)

type e2eReader struct{ n int }

func (r *e2eReader) Read(_ context.Context, _ *payload.LogFilters, c map[string]string, _ int) ([]logs.Raw, map[string]string, error) {
	r.n++
	if r.n > 1 {
		return nil, c, nil
	}
	now := time.Now().Unix()
	return []logs.Raw{
		{TS: now, Source: "journald", Native: "journald", Level: 3, Message: "e2e login failed password=hunter2 for root",
			Fields: map[string]string{"unit": "sshd.service", "identifier": "sshd"}},
		{TS: now, Source: "journald", Native: "journald", Level: 4, Message: "e2e disk almost full", Fields: map[string]string{}},
	}, map[string]string{"journald": "e2e-cursor"}, nil
}

// logsE2E (slice 10 B): the executor collects with the held log_filter_set (redact on the device), the agent uploads
// the LOGBATCH to POST /v1/logs, and mmp-admin logs query finds it by device, level and text, redacted.
func logsE2E(t *testing.T, e *env, x *executor.Executor, deviceID string) {
	t.Helper()
	x.Collect.LogReader = &e2eReader{}
	x.Collect.CollectLogs(context.Background())
	var out string
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		out = e.run("mmp-admin", "logs", "query", "--config", e.cfg, "--device", deviceID, "--since", "10m", "--text", "e2e")
		if strings.Contains(out, "e2e disk almost full") {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	if !strings.Contains(out, "e2e login failed password=*** for root") || strings.Contains(out, "hunter2") || !strings.Contains(out, `"unit":"sshd.service"`) {
		t.Fatalf("logs query:\n%s", out)
	}
	if out := e.run("mmp-admin", "logs", "query", "--config", e.cfg, "--device", deviceID, "--since", "10m", "--level", "error", "--text", "e2e"); strings.Contains(out, "disk almost full") ||
		!strings.Contains(out, "error") {
		t.Fatalf("level filter:\n%s", out)
	}
	if out := e.run("mmp-admin", "logs", "gaps", "--config", e.cfg, "--device", deviceID); !strings.Contains(out, "no missing log batches") {
		t.Fatalf("gaps:\n%s", out)
	}
}
