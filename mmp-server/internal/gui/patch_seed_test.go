// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui_test

import (
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/server/internal/ingest"
	"mmp/server/internal/jobs"
)

// The patch status tests feed the pages the way the lab does: signed RESULT and INVENTORY envelopes through the
// real intake, so what the pages show is what patchstate stored from verified objects.

func builtinTask(id, action, risk, reboot string, os ...payload.TaskOS) payload.Task {
	return payload.Task{TaskID: id, Version: "1.0.0", Name: action, OS: os, Kind: "builtin", Action: action, Risk: risk, Reboot: reboot,
		Network: "none", TimeoutS: 3600, Output: payload.TaskOutput{Format: "json"}, Params: map[string]payload.ParamSpec{}}
}

// patchTasks are the four built-in tasks the patch status follows; the install tasks carry the parameters that make
// them security installs (wua.install all_security, pkg.upgrade scope).
func patchTasks() []payload.Task {
	win := payload.TaskOS{Family: "windows", MinVersion: "10.0"}
	lin := []payload.TaskOS{{Family: "ubuntu", MinVersion: "22.04"}, {Family: "rhel", MinVersion: "9"}}
	wi := builtinTask("lab.patch.wua.install", "wua.install", "privileged", "may", win)
	wi.Params = map[string]payload.ParamSpec{"all_security": {Type: "bool", Default: false}}
	pu := builtinTask("lab.patch.pkg.upgrade", "pkg.upgrade", "privileged", "may", lin...)
	pu.Params = map[string]payload.ParamSpec{"scope": {Type: "string", Enum: []string{"security", "all", "packages"}, MaxLen: func() *int64 { n := int64(8); return &n }()}}
	return []payload.Task{builtinTask("lab.patch.wua.scan", "wua.scan", "read-only", "never", win), wi,
		builtinTask("lab.patch.pkg.list", "pkg.list_updates", "read-only", "never", lin...), pu}
}

// admin is a privileged handle on the test database for fixture writes: with MMP_TEST_GRANTS=1 the world's own handle
// is the run-time account, which may not write what a test needs to set up.
func (w *world) admin() *sql.DB {
	w.t.Helper()
	base := strings.TrimSuffix(os.Getenv("MMP_TEST_DSN"), "/") + "/"
	d, err := sql.Open("mysql", base+w.f.DSN[strings.LastIndex(w.f.DSN, "/")+1:])
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { d.Close() })
	return d
}

// postResult sends one signed RESULT of a new job of task on dev and fails the test unless it is acked.
func (w *world) postResult(task, dev string, key ed25519.PrivateKey, state string, finished int64, structured map[string]any) string {
	w.t.Helper()
	id, digest, err := w.f.Creator.Create(w.ctx, jobs.Request{DeviceID: dev, TaskDigest: w.f.Tasks[task], CreatedBy: "t"})
	if err != nil {
		w.t.Fatal(err)
	}
	if _, err := w.admin().Exec("UPDATE jobs SET state = 'delivered' WHERE job_id = ?", id); err != nil {
		w.t.Fatal(err)
	}
	boot, exit := payload.Boot{ID: "b1", Time: 100}, int64(0)
	r := payload.Result{JobID: id, RunID: ids.NewUUIDv7(), DeviceID: dev, TaskDigest: w.f.Tasks[task], JobDigest: digest, Boot: boot,
		StartedBoot: &boot, State: state, StartedAt: &finished, FinishedAt: &finished, Structured: structured}
	if state == "finished" {
		rb := structured["reboot_required"] == true
		r.ExitCode, r.RebootRequired = &exit, &rb
	}
	in := &ingest.Ingester{DB: w.f.DB, InstallationID: w.f.Installation}
	resp, err := in.Results(w.ctx, dev, []json.RawMessage{w.f.SignAs(w.t, key, "RESULT", r)})
	if err != nil || len(resp.Acked) != 1 {
		w.t.Fatalf("result not acked: %v %+v", err, resp)
	}
	return id
}

// postInventory sends one signed full INVENTORY.
func (w *world) postInventory(dev string, key ed25519.PrivateKey, seq, collected int64, sections map[string]any) {
	w.t.Helper()
	env := w.f.SignAs(w.t, key, "INVENTORY", payload.Inventory{DeviceID: dev, Seq: seq, Kind: "full", CollectedAt: collected,
		Boot: payload.Boot{ID: "b1", Time: 100}, Sections: sections})
	if _, err := (&ingest.Ingester{DB: w.f.DB, InstallationID: w.f.Installation}).Inventory(w.ctx, dev, env); err != nil {
		w.t.Fatalf("inventory %d: %v", seq, err)
	}
}

func wuaRow(i int, title string, sev any) map[string]any {
	return map[string]any{"update_id": fmt.Sprintf("%08x-0000-4000-8000-000000000000", i), "kb": fmt.Sprintf("KB50%05d", i), "title": title,
		"categories": []any{"Security Updates"}, "severity": sev, "size": 52428800, "reboot": "may"}
}

// wuaScanResult is a wua.scan structured result; counts nil leaves the member out.
func wuaScanResult(truncated bool, counts map[string]any, rows ...map[string]any) map[string]any {
	ups := []any{}
	for _, r := range rows {
		ups = append(ups, r)
	}
	s := map[string]any{"source_used": "wsus", "source_endpoint": "https://wsus.example.test:8531", "held_back": map[string]any{"deferral_active": false},
		"truncated": truncated, "updates": ups}
	if counts != nil {
		s["counts"] = counts
	}
	return s
}

func pkgListResult(known bool, rows ...map[string]any) map[string]any {
	ups := []any{}
	for _, r := range rows {
		ups = append(ups, r)
	}
	return map[string]any{"manager": "apt", "updates": ups, "security_known": known, "truncated": false, "repos_refused": []any{}, "learned_hosts": []any{}}
}

func pkgRow(name string, sec bool) map[string]any {
	return map[string]any{"name": name, "from": "1.0-1", "to": "1.0-2", "security": sec}
}

func wuaInstallResult(kbs ...string) map[string]any {
	ups := []any{}
	for i, kb := range kbs {
		ups = append(ups, map[string]any{"kb": kb, "update_id": fmt.Sprintf("%08x-1111-4000-8000-000000000000", i), "result": "installed"})
	}
	return map[string]any{"source_used": "wu", "source_endpoint": nil, "counts": map[string]any{"failed": 0, "installed": len(kbs), "not_applicable": 0,
		"staged_by_os": 0}, "reboot_required": false, "truncated": false, "updates": ups}
}

func pkgUpgradeResult() map[string]any {
	return map[string]any{"manager": "apt", "scope": "security", "installed": []any{map[string]any{"name": "openssl", "from": "1", "to": "2"}},
		"failed": []any{}, "truncated": false, "reboot_required": false, "audit": map[string]any{"interrupted": false, "repaired": false},
		"repos_refused": []any{}, "learned_hosts": []any{}}
}

func winInventory(ubr int, pending bool, qfe ...string) map[string]any {
	s := map[string]any{"os": map[string]any{"family": "windows", "build": map[string]any{"major": 10, "minor": 0, "build": 26100, "ubr": ubr},
		"edition": "Professional", "display_version": "24H2", "product_name": "Windows 11 Pro"},
		"reboot_pending": map[string]any{"pending": pending, "sources": []any{}}}
	if pending {
		s["reboot_pending"] = map[string]any{"pending": true, "sources": []any{"cbs_reboot_pending"}}
	}
	if qfe != nil {
		s["updates"] = map[string]any{"qfe": qfe}
	}
	return s
}

func linInventory(distro, version, kernel string, pending bool, repos ...map[string]any) map[string]any {
	src := []any{}
	if pending {
		src = []any{"reboot-required"}
	}
	s := map[string]any{"os": map[string]any{"family": "linux", "id": distro, "version": version, "kernel": kernel},
		"reboot_pending": map[string]any{"pending": pending, "sources": src}}
	if repos != nil {
		var rs []any
		for _, r := range repos {
			rs = append(rs, r)
		}
		s["repos"] = rs
	}
	return s
}
