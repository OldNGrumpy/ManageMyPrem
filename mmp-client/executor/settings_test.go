// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows

package executor

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"mmp/client/executor/store"
	"mmp/common/devtrust"
	"mmp/common/payload"
	"mmp/common/refusal"
)

func (r *rig) configItem(kind, id string, body string) ([]byte, string) {
	r.t.Helper()
	env, err := devtrust.Sign("CONFIG_ITEM", inst, payload.ConfigItem{ItemID: id, Version: "1", Kind: kind, Body: json.RawMessage(body)}, r.keys.CatalogKey())
	if err != nil {
		r.t.Fatal(err)
	}
	d, _ := devtrust.Digest(env)
	return env, d
}

func (r *rig) settings(s payload.Settings) *struct {
	Installed bool
	Refusal   string
} {
	r.t.Helper()
	if s.DeviceID == "" {
		s.DeviceID = r.device
	}
	if s.IssuedAt == 0 {
		s.IssuedAt = time.Now().Unix() - 5
	}
	if s.Collectors == nil {
		s.Collectors = map[string]int64{"health": 120}
	}
	if s.Buffer == (payload.Buffer{}) {
		s.Buffer = payload.Buffer{MaxBytes: 1 << 20, MaxAgeS: 3600}
	}
	env, err := devtrust.Sign("SETTINGS", inst, s, r.jobKey)
	if err != nil {
		r.t.Fatal(err)
	}
	resp := r.install(env)
	return &struct {
		Installed bool
		Refusal   string
	}{resp.Installed, resp.Refusal}
}

const logFilters = `{"daily_cap_bytes":1048576,"max_entry_bytes":4096,"on_cap":"errors_only","linux":{"journald":[{"priority_max":4}]}}`

// Slice 9a: CONFIG_ITEM and SETTINGS install (Client 5.2, Common 5.5, 5.11), at most one active egress_rules item
// (N259), and maintenance windows enforced at start (D25, N205).
func TestSettingsAndWindows(t *testing.T) {
	r := newRig(t)
	ch := script("lab.change", "true", "text", 30)
	ch.Risk = "change"
	ds := r.catalog(1, ch)
	lf, lfd := r.configItem("log_filters", "lab.logs", logFilters)
	eg, egd := r.configItem("egress_rules", "lab.egress", `{"internal_repos":[{"host":"mmp.example.test","cidrs":["192.168.77.0/24"],"ports":[443]}]}`)
	eg2, eg2d := r.configItem("egress_rules", "lab.egress2", `{"hosts":[{"host":"repo.example.com","ports":[443],"purpose":"x"}]}`)
	for _, e := range [][]byte{lf, eg, eg2} {
		if resp := r.install(e); !resp.Installed {
			t.Fatalf("config item: %+v", resp)
		}
	}
	// Two egress_rules items: the catalog doesn't activate.
	two, _ := r.keys.Catalog(2, time.Now().Unix()-20, []string{ds[0], lfd, egd, eg2d})
	if resp := r.install(two); resp.Installed {
		if v, _ := r.x.Versions(); v.Catalog == 2 {
			t.Fatal("a catalog with two egress_rules items was activated")
		}
	}
	cat, _ := r.keys.Catalog(3, time.Now().Unix()-10, []string{ds[0], lfd, egd})
	if resp := r.install(cat); !resp.Installed {
		t.Fatalf("catalog 3: %+v", resp)
	}
	if v, _ := r.x.Versions(); v.Catalog != 3 {
		t.Fatalf("catalog %d", v.Catalog)
	}
	if d, items, _ := store.ActiveConfig(r.x.Store.DB, "egress_rules"); len(items) != 1 || d[0] != egd {
		t.Fatalf("active egress rules %v", d)
	}
	// SETTINGS: refusals change nothing.
	for name, c := range map[string]struct {
		s    payload.Settings
		want refusal.Code
	}{
		"unknown window":        {payload.Settings{SettingsVersion: 1, MaintenanceWindowIDs: []string{"nope"}, LogFilterSet: lfd, ScanIntervalS: 3600}, refusal.Baseline},
		"inactive filter set":   {payload.Settings{SettingsVersion: 1, MaintenanceWindowIDs: []string{"always"}, LogFilterSet: egd, ScanIntervalS: 3600}, refusal.Baseline},
		"collector below limit": {payload.Settings{SettingsVersion: 1, MaintenanceWindowIDs: []string{"always"}, LogFilterSet: lfd, ScanIntervalS: 3600, Collectors: map[string]int64{"health": 5}}, refusal.Baseline},
		"another device":        {payload.Settings{SettingsVersion: 1, DeviceID: "01928f3e-0000-7000-8000-0000000000ff", MaintenanceWindowIDs: []string{"always"}, LogFilterSet: lfd, ScanIntervalS: 3600}, refusal.Device},
	} {
		if got := r.settings(c.s); got.Installed || got.Refusal != string(c.want) {
			t.Errorf("%s: %+v, want %s", name, got, c.want)
		}
	}
	if v, _ := r.x.Versions(); v.Settings != 0 {
		t.Fatalf("held settings %d after refusals", v.Settings)
	}
	// A baseline that enforces windows, with a window that isn't open now.
	now := time.Now().UTC()
	later := now.Add(6 * time.Hour)
	cls := devtrust.DefaultClass()
	cls.EnforceWindows = true
	cls.MaintenanceWindows = append(cls.MaintenanceWindows, payload.Window{ID: "later", Days: []string{[]string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}[later.Weekday()]},
		Start: fmt.Sprintf("%02d:00", later.Hour()), End: fmt.Sprintf("%02d:59", later.Hour()), TZ: "UTC"})
	bl, _ := r.keys.Baseline(2, time.Now().Unix()-5, map[string]payload.ClassBaseline{"lab": cls})
	if resp := r.install(bl); !resp.Installed {
		t.Fatalf("baseline 2: %+v", resp)
	}
	if got := r.settings(payload.Settings{SettingsVersion: 1, MaintenanceWindowIDs: []string{"later"}, LogFilterSet: lfd, ScanIntervalS: 3600}); !got.Installed {
		t.Fatalf("settings 1: %+v", got)
	}
	if got := r.settings(payload.Settings{SettingsVersion: 1, MaintenanceWindowIDs: []string{"always"}, LogFilterSet: lfd, ScanIntervalS: 3600}); got.Refusal != string(refusal.VersionRollback) {
		t.Fatalf("settings 1 again: %+v", got)
	}
	env, j := r.job(ds[0], func(x *payload.Job) { x.NotAfter = x.NotBefore + 86000 }) // can still fit the later window
	if resp := r.submit(env); resp.State != "queued" {
		t.Fatalf("change job: %+v", resp)
	}
	time.Sleep(1500 * time.Millisecond)
	r.x.Jobs.Wake()
	time.Sleep(500 * time.Millisecond)
	var state string
	var rc sql.NullString
	r.x.Store.DB.QueryRow("SELECT state, refusal FROM jobs WHERE job_id = ?", j.JobID).Scan(&state, &rc)
	if state != "queued" {
		t.Fatalf("change job outside its window: %s %s", state, rc.String)
	}
	// SETTINGS 2 select the open window: the job runs.
	if got := r.settings(payload.Settings{SettingsVersion: 2, MaintenanceWindowIDs: []string{"always", "later"}, LogFilterSet: lfd, ScanIntervalS: 3600}); !got.Installed {
		t.Fatalf("settings 2: %+v", got)
	}
	r.x.Jobs.Wake()
	r.results(j.JobID, "finished")
	if s := r.status(); s.Held.Settings != 2 {
		t.Fatalf("STATUS held settings %d", s.Held.Settings)
	}
}
