// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package jobs

import (
	"context"
	"database/sql"
	"testing"

	"mmp/client/actions/wua"
	"mmp/client/executor/store"
	"mmp/common/canon"
	"mmp/common/payload"
	"mmp/common/refusal"
	"mmp/common/schema"
)

type fakeAction struct{ out ActionOutcome }

func (f fakeAction) Declaration() Declaration {
	return Declaration{Params: map[string]payload.ParamSpec{}, Reboot: "never", Network: "none", Format: "json"}
}
func (f fakeAction) Run(context.Context, ActionRequest) ActionOutcome { return f.out }

func strp(s string) *string { return &s }

// BuildBuiltin: every RESULT it builds passes the RESULT schema and the built-in rules, and a result object that
// fails its schema or BuiltinResult is dropped with structured_error schema (R213, R224, R226).
func TestBuildBuiltin(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.Tx(context.Background(), func(tx *sql.Tx) error { return store.SetMeta(tx, "device_id", "01928f3e-0000-7000-8000-0000000000dd") })
	e := &Engine{Store: st, Now: func() int64 { return 1795300000 }, Boot: func() payload.Boot { return payload.Boot{ID: "b", Time: 1795200000} }}
	row := &journalRow{JobID: "01928f3e-0000-7000-8000-0000000000a1", RunID: "01928f3e-0000-7000-8000-0000000000a2",
		JobDigest:  "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		TaskDigest: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
	row.StartedAt = sql.NullInt64{Int64: 1795299900, Valid: true}
	row.BootID, row.BootTime = sql.NullString{String: "b", Valid: true}, sql.NullInt64{Int64: 1795200000, Valid: true}
	hb := map[string]any{"deferral_active": false}
	scan, _ := wua.ScanResult(wua.Source{Used: strp("wu")}, hb, []wua.RawUpdate{{UpdateID: "abcdef01-2345-4678-9abc-def012345678", KBs: []string{"5048667"}, Title: "T", Severity: "Critical", Reboot: 2}})
	failedScan, _ := wua.FailedScan(wua.Source{}, hb, "update_server_unavailable")
	inst, _ := wua.InstallResult(wua.Source{Used: strp("wu")}, []wua.RawRow{{UpdateID: "abcdef01-2345-4678-9abc-def012345678", KB: "KB5048667", Result: "installed"}}, true)
	bad := map[string]any{"source_used": "wu", "updates": []any{}} // misses members
	for _, c := range []struct {
		name, action string
		out          ActionOutcome
		state, serr  string
		structured   bool
		reboot       *bool
	}{
		{"scan", "wua.scan", ActionOutcome{Structured: scan}, "finished", "", true, new(bool)},
		{"failed scan with reason", "wua.scan", ActionOutcome{Structured: failedScan, Failed: true}, "failed", "", true, nil},
		{"reason on a finished scan (R226)", "wua.scan", ActionOutcome{Structured: failedScan}, "failed", "schema", false, nil},
		{"install copies reboot_required (R224)", "wua.install", ActionOutcome{Structured: inst}, "finished", "", true, func() *bool { b := true; return &b }()},
		{"object fails its schema", "wua.scan", ActionOutcome{Structured: bad}, "failed", "schema", false, nil},
		{"whole-action timeout", "wua.install", ActionOutcome{Termination: "timeout", Exit: 1}, "failed", "", false, nil},
		{"timeout during the install (N187)", "wua.install", ActionOutcome{Interrupted: true, Stdout: "install interrupted", Structured: inst}, "interrupted", "", false, nil},
	} {
		r := e.BuildBuiltin(st.DB, row, &payload.Task{Action: c.action}, c.out)
		if r.State != c.state || r.StructuredError != c.serr || (r.Structured != nil) != c.structured {
			t.Errorf("%s: state %s structured_error %q structured %v", c.name, r.State, r.StructuredError, r.Structured != nil)
		}
		if (r.RebootRequired == nil) != (c.reboot == nil) || r.RebootRequired != nil && *r.RebootRequired != *c.reboot {
			t.Errorf("%s: reboot_required %v", c.name, r.RebootRequired)
		}
		if c.state == "interrupted" && (r.ExitCode != nil || r.Termination != "" || r.StartedBoot == nil || r.RefusalCode != "") {
			t.Errorf("%s: interrupted RESULT carries exit %v termination %q started_boot %v", c.name, r.ExitCode, r.Termination, r.StartedBoot)
		}
		b, _ := canon.Marshal(r)
		if code, path, err := schema.Validate("RESULT", b); code != refusal.OK {
			t.Errorf("%s: RESULT schema %s at %s: %v", c.name, code, path, err)
		}
		v, _ := canon.Parse(b)
		if code, path := schema.BuiltinResult(c.action, v); code != refusal.OK {
			t.Errorf("%s: BuiltinResult %s at %s", c.name, code, path)
		}
	}
}

func TestCheckBuiltin(t *testing.T) {
	e := &Engine{Actions: map[string]Action{"wua.scan": fakeAction{}}}
	ok := &payload.Task{Kind: "builtin", Action: "wua.scan", Network: "none", Reboot: "never", Output: payload.TaskOutput{Format: "json"}, Params: map[string]payload.ParamSpec{}}
	if code, err := e.checkBuiltin(ok); code != refusal.OK {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(t *payload.Task){
		"unknown action": func(t *payload.Task) { t.Action = "wua.install" },
		"network":        func(t *payload.Task) { t.Network = "artifact" },
		"format":         func(t *payload.Task) { t.Output.Format = "text" },
		"reboot wider":   func(t *payload.Task) { t.Reboot = "always" },
		"extra param":    func(t *payload.Task) { t.Params = map[string]payload.ParamSpec{"x": {Type: "bool"}} },
	} {
		tk := *ok
		mod(&tk)
		if code, _ := e.checkBuiltin(&tk); code != refusal.TaskInvalid {
			t.Errorf("%s: %s", name, code)
		}
	}
}
