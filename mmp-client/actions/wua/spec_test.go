// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package wua

import (
	"fmt"
	"testing"

	"mmp/common/refusal"
	"mmp/common/schema"
	commonwua "mmp/common/wua"
)

var hb = map[string]any{"deferral_active": false}

func raw(i int, sev string) RawUpdate {
	return RawUpdate{UpdateID: fmt.Sprintf("%08x-0000-4000-8000-%012x.201", i, i), KBs: []string{fmt.Sprint(5000000 + i)},
		Title: fmt.Sprintf("Update %d\x01", i), Categories: []string{"Security Updates", "Windows Server 2025", "Security Updates"},
		Severity: sev, Size: int64(i) * 1000, Reboot: int64(i % 3)}
}

func TestTypeUpdate(t *testing.T) {
	u := TypeUpdate(RawUpdate{UpdateID: "ABCDEF01-2345-4678-9ABC-DEF012345678.200", KBs: []string{"5048667", "123"}, Title: "T",
		Severity: "", Size: -1, Reboot: 1})
	if u["update_id"] != "abcdef01-2345-4678-9abc-def012345678" || u["kb"] != "KB5048667" || u["severity"] != nil ||
		u["size"] != int64(0) || u["reboot"] != "always" {
		t.Fatalf("%v", u)
	}
	if KB([]string{"12"}) != nil || KB(nil) != nil || KB([]string{"KB123456789"}) != nil {
		t.Fatal("bad kb accepted")
	}
}

func TestClassification(t *testing.T) {
	const (
		critical = "e6cf1350-c01b-414d-a61f-263d14d133b4"
		rollup   = "28bc880e-0592-4cbf-8f95-6d9b44a82b0f"
		def      = "e0789628-ce08-4437-be74-2495b842f43b"
	)
	for _, c := range []struct {
		ids  []string
		want string
	}{
		{[]string{SecurityCategoryID}, "security"},
		{[]string{critical}, "critical"},
		{[]string{def}, "definition"},
		{[]string{rollup}, "update_rollup"},
		{[]string{"cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83"}, "updates"},
		{[]string{"b54e7d24-7add-428f-8b75-90a396fa584f"}, "feature_pack"},
		{[]string{"68c5b0a3-d1a6-4553-ae49-01d3a7827828"}, "service_pack"},
		{[]string{"b4832bd8-e735-4761-8daf-37f882276dab"}, "tools"},
		{[]string{"ebfc1fc5-71a4-4f7b-9aca-3b9a503104a0"}, "drivers"},
		{[]string{"3689bdc8-b205-4af4-8d4a-a63924c5e9d5"}, "upgrades"},
		{[]string{"E6CF1350-C01B-414D-A61F-263D14D133B4"}, "critical"}, // WUA's case doesn't matter
		{[]string{"00000000-0000-4000-8000-000000000001"}, "other"},    // a classification we don't know
		{nil, "other"}, // no classification category
		{[]string{rollup, critical, SecurityCategoryID}, "security"},                // several: security first
		{[]string{def, rollup}, "definition"},                                       // then the order of the key list
		{[]string{"00000000-0000-4000-8000-000000000001", rollup}, "update_rollup"}, // a known one beats an unknown one
	} {
		if got := Classification(c.ids); got != c.want {
			t.Errorf("%v: %q, want %q", c.ids, got, c.want)
		}
	}
	if len(classificationIDs) != len(schema.ScanClassifications)-1 {
		t.Fatalf("%d IDs for %d keys", len(classificationIDs), len(schema.ScanClassifications))
	}
	for _, k := range classificationIDs {
		if !validClass[k] {
			t.Fatalf("key %q not in the schema", k)
		}
	}
	// Every key the client can send passes the schema; a missing or foreign key becomes "other".
	for _, k := range append(append([]string{}, schema.ScanClassifications...), "", "Security Updates") {
		u := raw(1, "Critical")
		u.Class = k
		r, err := ScanResult(Source{Used: strp("wu")}, hb, []RawUpdate{u})
		if err != nil {
			t.Fatal(err)
		}
		if code, path := schema.Structured("wua.scan", r); code != refusal.OK {
			t.Fatalf("%q: %s at %s", k, code, path)
		}
		got := r["updates"].([]any)[0].(map[string]any)["classification"]
		if want := map[string]string{"": "other", "Security Updates": "other"}[k]; want != "" && got != want || want == "" && got != k {
			t.Fatalf("%q sent as %v", k, got)
		}
	}
}

func TestScanResultSchema(t *testing.T) {
	var ups []RawUpdate
	for i := 0; i < 130; i++ {
		ups = append(ups, raw(i, []string{"Critical", "Important", "", "Low", "Bogus"}[i%5]))
	}
	ups = append(ups, raw(3, "Critical")) // a second revision of the same update: one row
	for _, src := range []Source{{Used: strp("wu")}, {Used: strp("wsus"), Endpoint: strp("http://wsus.lan:8530")}, {Used: strp("wsus")}, {}} {
		r, err := ScanResult(src, hb, ups)
		if err != nil {
			t.Fatal(err)
		}
		if code, path := schema.Structured("wua.scan", r); code != refusal.OK {
			t.Fatalf("%v: %s at %s", src, code, path)
		}
		if r["truncated"] != true || len(r["updates"].([]any)) != 100 {
			t.Fatalf("cut: %v %d", r["truncated"], len(r["updates"].([]any)))
		}
		first := r["updates"].([]any)[0].(map[string]any)
		if first["severity"] != "Critical" {
			t.Fatalf("most severe first: %v", first)
		}
		for _, u := range r["updates"].([]any) {
			if _, has := u.(map[string]any)["classification"]; !has {
				t.Fatalf("no classification: %v", u)
			}
		}
	}
	small, _ := ScanResult(Source{Used: strp("mu")}, hb, ups[:3])
	if small["truncated"] != false || len(small["updates"].([]any)) != 3 {
		t.Fatal(small)
	}
	for _, reason := range []string{"timeout", "update_server_unavailable"} {
		f, err := FailedScan(Source{}, hb, reason)
		if err != nil {
			t.Fatal(err)
		}
		if code, path := schema.Structured("wua.scan", f); code != refusal.OK {
			t.Fatalf("%s: %s at %s", reason, code, path)
		}
	}
}

// counts covers every distinct update the scan returned, also those beyond the 100 listed; a failed scan sends all 0.
func TestScanCounts(t *testing.T) {
	many := func(n int) []RawUpdate {
		var ups []RawUpdate
		for i := 0; i < n; i++ {
			ups = append(ups, raw(i, []string{"Critical", "Important", "", "Low", "Bogus", "Moderate"}[i%6]))
		}
		return ups
	}
	zero := map[string]int64{"critical": 0, "important": 0, "low": 0, "moderate": 0, "unrated": 0}
	for _, c := range []struct {
		name      string
		ups       []RawUpdate
		reason    string
		want      map[string]int64
		truncated bool
	}{
		{"nothing found", nil, "", zero, false},
		{"3 found, all listed", many(3), "", map[string]int64{"critical": 1, "important": 1, "low": 0, "moderate": 0, "unrated": 1}, false},
		// 214 = 35 or 36 per slot of six; "" and "Bogus" are unrated
		{"214 found, 100 listed", many(214), "", map[string]int64{"critical": 36, "important": 36, "low": 36, "moderate": 35, "unrated": 71}, true},
		{"a second revision counted once", append(many(3), raw(0, "Critical")), "",
			map[string]int64{"critical": 1, "important": 1, "low": 0, "moderate": 0, "unrated": 1}, false},
		{"failed scan", nil, "timeout", zero, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			var r map[string]any
			var err error
			if c.reason != "" {
				r, err = FailedScan(Source{Used: strp("wu")}, hb, c.reason)
			} else {
				r, err = ScanResult(Source{Used: strp("wu")}, hb, c.ups)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := Check("wua.scan", r); err != nil {
				t.Fatal(err)
			}
			got := r["counts"].(map[string]any)
			var sum int64
			for k, n := range c.want {
				if got[k] != n {
					t.Errorf("%s: got %v, want %d", k, got[k], n)
				}
				sum += n
			}
			if len(got) != len(c.want) || r["truncated"] != c.truncated {
				t.Fatalf("counts %v, truncated %v", got, r["truncated"])
			}
			if listed := int64(len(r["updates"].([]any))); c.truncated && (listed != schema.WUAMaxUpdates || sum <= listed) {
				t.Fatalf("listed %d of %d", listed, sum)
			}
		})
	}
	// A count is capped at WUAMaxCount and the result stays valid.
	rows := make([]any, schema.WUAMaxCount+5)
	for i := range rows {
		rows[i] = map[string]any{"severity": "Low"}
	}
	if c := ScanCounts(rows); c["low"] != int64(schema.WUAMaxCount) || c["critical"] != int64(0) {
		t.Fatal(c)
	}
}

func TestInstallResultSchema(t *testing.T) {
	var rows []RawRow
	for i := 0; i < 120; i++ {
		r := RawRow{UpdateID: fmt.Sprintf("%08x-0000-4000-8000-%012x", i, i), KB: fmt.Sprintf("KB%d", 5100000+i), Severity: "Important", Result: "installed"}
		switch i % 4 {
		case 1:
			r.Result, r.HResult, r.Reason = "failed", "0x80240016", "installer_busy"
		case 2:
			r.Result, r.InstalledBy = "not_applicable", "MoUpdateOrchestrator"
		case 3:
			if i < 100 {
				r.Result = "installed"
			} else {
				r.Result, r.InstalledBy, r.Severity = "staged_by_os", "MoUpdateOrchestrator", "Low" // beyond the shown rows
			}
		}
		rows = append(rows, r)
	}
	r, err := InstallResult(Source{Used: strp("wu")}, rows, false)
	if err != nil {
		t.Fatal(err)
	}
	if code, path := schema.Structured("wua.install", r); code != refusal.OK {
		t.Fatalf("%s at %s", code, path)
	}
	c := r["counts"].(map[string]any)
	if c["staged_by_os"] != int64(5) || c["failed"] != int64(30) || r["truncated"] != true || r["reboot_required"] != true {
		t.Fatalf("counts %v truncated %v reboot %v", c, r["truncated"], r["reboot_required"])
	}
	if commonwua.InstallOutcome(r) != "failed" {
		t.Fatal("outcome")
	}
	ok, _ := InstallResult(Source{Used: strp("wsus"), Endpoint: strp("https://wsus.lan:8531")}, rows[:1], true)
	if code, path := schema.Structured("wua.install", ok); code != refusal.OK || commonwua.InstallOutcome(ok) != "ok" {
		t.Fatalf("%s at %s", code, path)
	}
	none, _ := InstallResult(Source{Used: strp("wu")}, nil, false)
	if code, path := schema.Structured("wua.install", none); code != refusal.OK {
		t.Fatalf("empty install: %s at %s", code, path)
	}
	for _, reason := range []string{"timeout", "update_server_unavailable"} {
		f, _ := FailedInstall(Source{}, reason)
		if code, path := schema.Structured("wua.install", f); code != refusal.OK {
			t.Fatalf("%s: %s at %s", reason, code, path)
		}
	}
	// BuiltinResult on the whole RESULT (R224, R226): the copy of reboot_required and the reason/state rule.
	res := map[string]any{"state": "finished", "reboot_required": true, "structured": r}
	if code, _ := schema.BuiltinResult("wua.install", res); code != refusal.OK {
		t.Fatal(code)
	}
	res["reboot_required"] = false
	if code, _ := schema.BuiltinResult("wua.install", res); code == refusal.OK {
		t.Fatal("R224 copy mismatch accepted")
	}
	f, _ := FailedInstall(Source{}, "timeout")
	if code, _ := schema.BuiltinResult("wua.install", map[string]any{"state": "failed", "structured": f}); code != refusal.OK {
		t.Fatal(code)
	}
}

func TestDecideSource(t *testing.T) {
	sel := &Msg{Type: "selection", Selection: SSDefault}
	wsus := Policy{Kind: "wsus", WUServer: "HTTP://WSUS.lan:8530/", ReadOK: true}
	str := func(p *string) string {
		if p == nil {
			return "null"
		}
		return *p
	}
	for _, c := range []struct {
		name       string
		mode       string
		sel        *Msg
		snaps      []Policy
		used, endp string
	}{
		{"killed before the report", "respect", nil, []Policy{wsus, wsus}, "null", "null"},
		{"wsus unchanged", "respect", sel, []Policy{wsus, wsus, wsus}, "wsus", "http://wsus.lan:8530"},
		{"WUServer changed and back (R239)", "respect", sel, []Policy{wsus, {Kind: "wsus", WUServer: "http://other:8530", ReadOK: true}, wsus}, "wsus", "null"},
		{"WUServer unreadable", "respect", sel, []Policy{{Kind: "wsus", WUServer: "", ReadOK: false}, wsus}, "wsus", "null"},
		{"not normalizable", "respect", sel, []Policy{{Kind: "wsus", WUServer: "ftp://x", ReadOK: true}}, "wsus", "null"},
		{"kind changed", "respect", sel, []Policy{wsus, {}}, "null", "null"},
		{"no policy, MU default", "respect", &Msg{MUDefault: true}, []Policy{{}, {}}, "mu", "null"},
		{"no policy", "respect", sel, []Policy{{}}, "wu", "null"},
		{"mdm", "respect", sel, []Policy{{Kind: "wufb-mdm"}, {Kind: "wufb-mdm"}}, "wufb-mdm", "null"},
		{"mmp with MU", "mmp", &Msg{Selection: SSOthers, ServiceID: MUServiceID}, []Policy{wsus}, "mu", "null"},
		{"mmp without MU", "mmp", &Msg{Selection: SSWindowsUpdate}, []Policy{wsus}, "wu", "null"},
	} {
		s := DecideSource(c.mode, c.sel, c.snaps)
		u, e := s.values()
		gotU, gotE := fmt.Sprint(u), fmt.Sprint(e)
		if u == nil {
			gotU = "null"
		}
		if e == nil {
			gotE = "null"
		}
		if gotU != c.used || gotE != c.endp {
			t.Errorf("%s: %s %s (raw %s %s), want %s %s", c.name, gotU, gotE, str(s.Used), str(s.Endpoint), c.used, c.endp)
		}
	}
}

func TestPolicyAndHeldBack(t *testing.T) {
	if p := PolicyFrom(map[string]string{"WUServer": "http://w:8530"}, map[string]string{"UseWUServer": "1"}, nil); p.Kind != "wsus" {
		t.Fatal(p)
	}
	if p := PolicyFrom(nil, map[string]string{"UseWUServer": "1"}, nil); p.Kind != "" { // stray UseWUServer (U5)
		t.Fatal(p)
	}
	if p := PolicyFrom(nil, nil, map[string]string{"DeferQualityUpdatesPeriodInDays": "3"}); p.Kind != "wufb-mdm" {
		t.Fatal(p)
	}
	h := HeldBack(nil, map[string]string{"DeferQualityUpdatesPeriodInDays": "3"}, nil, map[string]string{"PauseUpdatesExpiryTime": "2099-01-01T00:00:00Z"})
	r, _ := FailedScan(Source{Used: strp("wufb-mdm")}, h, "timeout")
	if code, path := schema.Structured("wua.scan", r); code != refusal.OK || h["deferral_active"] != true || h["quality_deferral_days"] != int64(3) {
		t.Fatalf("%v %s %s", h, code, path)
	}
}

func TestTransient(t *testing.T) {
	for h, want := range map[string]bool{"0x80244022": true, "0x8024401C": true, "0x80244007": true, "0x80248014": false,
		"0x80240016": false, "0x80244017": true, "": false} {
		if Transient(h) != want {
			t.Errorf("%s: want %v", h, want)
		}
	}
}

func TestWantedKB(t *testing.T) {
	u := RawUpdate{KBs: []string{"5048667"}, Security: true}
	if !WantedKB(u, map[string]bool{"KB5048667": true}, false) || !WantedKB(u, nil, true) || WantedKB(u, map[string]bool{"KB1234567": true}, false) {
		t.Fatal("selection")
	}
}

func TestNotOffered(t *testing.T) {
	got := NotOffered([]string{"KB5000002", "kb5000001"}, []RawRow{{KB: "KB5000002"}})
	if len(got) != 1 || got[0] != "KB5000001" {
		t.Fatal(got)
	}
}

// TestCountsLine: N197, the counts as plain text in stdout.
func TestCountsLine(t *testing.T) {
	v, err := InstallResult(Source{}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := CountsLine(v["counts"]), "installed 0, failed 0, not_applicable 0, staged_by_os 0"; got != want {
		t.Fatalf("%q, want %q", got, want)
	}
}

// TestRebootDecision: N193, the 8.6 comparison. Server 2016/2019/W11 (all three newly set) → true; DD-GRUMPY1 (all
// set before, installer false) → false; a source newly set while the installer says false → true.
func TestRebootDecision(t *testing.T) {
	all := []string{SrcCBS, SrcSystemInfo, SrcWU}
	for _, c := range []struct {
		inst          bool
		before, after []string
		want          bool
		newly         int
	}{
		{true, nil, all, true, 3}, {false, all, all, false, 0}, {false, []string{SrcCBS}, []string{SrcCBS, SrcWU}, true, 1},
		{false, nil, nil, false, 0}, {true, all, all, true, 0}, {false, all, nil, false, 0},
	} {
		got, n := RebootDecision(c.inst, c.before, c.after)
		if got != c.want || len(n) != c.newly {
			t.Errorf("%+v: %v %v", c, got, n)
		}
	}
}
