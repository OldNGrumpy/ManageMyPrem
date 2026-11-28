// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows

package e2e

import (
	"os"
	"strings"
	"testing"
	"time"

	"mmp/client/executor"
	"mmp/client/executor/store"
)

// settingsE2E is slice 9a with the real binaries: a log_filters and an egress_rules CONFIG_ITEM through mmp-sign
// and the import, a CATALOG that activates them, the worker signing the device's SETTINGS (defaults), a group that
// changes a collector interval, and the in-process executor holding each new version.
func settingsE2E(t *testing.T, e *env, round func(string, []string, ...string) string, x *executor.Executor, catKey string) {
	os.WriteFile(e.p("logs.json"), []byte(`{"daily_cap_bytes":1048576,"max_entry_bytes":4096,"on_cap":"errors_only","linux":{"journald":[{"priority_max":4}]},`+
		`"redact":[{"pattern":"(?i)(password|token)=\\S+","replace":"$1=***"}]}`), 0o644)
	os.WriteFile(e.p("egress.json"), []byte(`{"internal_repos":[{"host":"localhost","cidrs":["10.0.0.0/8"],"ports":[443]}]}`), 0o644)
	e.run("mmp-admin", "export", "config-item", "--config", e.cfg, "--out", e.p("cfg-logs.draft.json"), "--kind", "log_filters",
		"--item-id", "lab.logs", "--version", "1", "--body-file", e.p("logs.json"))
	if rv := e.run("mmp-sign", "review", e.p("cfg-logs.draft.json")); !strings.Contains(rv, "CONFIG_ITEM log_filters lab.logs 1 (threshold change)") {
		t.Fatalf("config item review:\n%s", rv)
	}
	logs := round("cfg-logs", []string{"config-item", "--kind", "log_filters", "--item-id", "lab.logs", "--version", "1", "--body-file", e.p("logs.json")}, catKey)
	egress := round("cfg-egress", []string{"config-item", "--kind", "egress_rules", "--item-id", "lab.egress", "--version", "1", "--body-file", e.p("egress.json")}, catKey)
	_ = logs
	round("catalog-cfg", []string{"catalog", "--add", logs, "--add", egress}, catKey)
	held := func(min int64) int64 {
		t.Helper()
		deadline := time.Now().Add(75 * time.Second)
		for time.Now().Before(deadline) {
			if s, _ := store.Settings(x.Store.DB); s != nil && s.SettingsVersion >= min {
				return s.SettingsVersion
			}
			time.Sleep(500 * time.Millisecond)
		}
		t.Fatalf("the device never held SETTINGS version %d", min)
		return 0
	}
	v := held(1)
	s, _ := store.Settings(x.Store.DB)
	if s.LogFilterSet != logs || s.Collectors["health"] == 0 {
		t.Fatalf("SETTINGS %d: %+v", v, s)
	}
	if out := e.run("mmp-admin", "settings", "show", "--config", e.cfg, s.DeviceID); !strings.Contains(out, "same values as the signed SETTINGS") {
		t.Fatalf("settings show:\n%s", out)
	}
	os.WriteFile(e.p("group-lab.json"), []byte(`{"collectors":{"health":120}}`), 0o644)
	if out := e.run("mmp-admin", "group", "put", "--config", e.cfg, "--name", "lab", "--priority", "10", "--class", "lab", "--settings", e.p("group-lab.json")); !strings.Contains(out, "devices got new SETTINGS") {
		t.Fatalf("group put: %s", out)
	}
	held(v + 1)
	if s, _ := store.Settings(x.Store.DB); s.Collectors["health"] != 120 {
		t.Fatalf("group setting not delivered: %+v", s)
	}
	if out := e.run("mmp-admin", "group", "list", "--config", e.cfg); !strings.Contains(out, `"health":120`) {
		t.Fatalf("group list: %s", out)
	}
}
