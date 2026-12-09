// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package software_test

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/server/internal/db"
	"mmp/server/internal/fixture"
	"mmp/server/internal/ingest"
	"mmp/server/internal/jobs"
	"mmp/server/internal/software"
)

func builtin(id, action, family, minVer, risk, reboot string) payload.Task {
	return payload.Task{TaskID: id, Version: "1.0.0", Name: action, OS: []payload.TaskOS{{Family: family, MinVersion: minVer}},
		Kind: "builtin", Action: action, Risk: risk, Reboot: reboot, Network: "none", TimeoutS: 3600,
		Output: payload.TaskOutput{Format: "json"}, Params: map[string]payload.ParamSpec{}}
}

type env struct {
	t   *testing.T
	f   *fixture.Fixture
	in  *ingest.Ingester
	ctx context.Context
	t0  int64
	win string
	wk  ed25519.PrivateKey
	lin string
}

func newEnv(t *testing.T) *env {
	f := fixture.New(t, builtin("lab.wua.install", "wua.install", "windows", "10.0", "privileged", "may"),
		builtin("lab.pkg.upgrade", "pkg.upgrade", "ubuntu", "22.04", "privileged", "may"))
	e := &env{t: t, f: f, in: &ingest.Ingester{DB: f.DB, InstallationID: f.Installation}, ctx: context.Background(),
		t0: time.Now().Unix() - 100000, lin: f.DeviceID}
	e.win, e.wk = f.AddDevice(t, "WIN11-HOST", "windows")
	return e
}

func (e *env) key(dev string) ed25519.PrivateKey {
	if dev == e.win {
		return e.wk
	}
	return e.f.ExecutorPriv
}

// at is the collected_at of inventory seq.
func (e *env) at(seq int64) int64 { return e.t0 + seq*1000 }

// inventory posts a signed full INVENTORY (seq, collected_at e.at(seq)) through the real intake, schema check included.
func (e *env) inventory(dev string, seq int64, sections map[string]any) {
	e.t.Helper()
	sections["os"] = map[string]any{"family": "x"}
	envl := e.f.SignAs(e.t, e.key(dev), "INVENTORY", payload.Inventory{DeviceID: dev, Seq: seq, Kind: "full", CollectedAt: e.at(seq),
		Boot: payload.Boot{ID: "b1", Time: 100}, Sections: sections})
	if _, err := e.in.Inventory(e.ctx, dev, envl); err != nil {
		e.t.Fatalf("inventory %d: %v", seq, err)
	}
}

// pkgs makes a packages section from "name arch version" triples.
func pkgs(truncated bool, list ...string) map[string]any {
	items := []any{}
	for _, s := range list {
		f := strings.Fields(s)
		items = append(items, map[string]any{"name": f[0], "arch": f[1], "version": f[2]})
	}
	return map[string]any{"packages": items, "packages_truncated": truncated}
}

func progs(list ...map[string]any) map[string]any {
	items := []any{}
	for _, p := range list {
		items = append(items, p)
	}
	return map[string]any{"programs": items, "programs_truncated": false}
}

// result posts a finished RESULT of a new job of task on dev, finished at fin.
func (e *env) result(task, dev string, fin int64, structured map[string]any) string {
	e.t.Helper()
	id, digest, err := e.f.Creator.Create(e.ctx, jobs.Request{DeviceID: dev, TaskDigest: e.f.Tasks[task], CreatedBy: "t"})
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.f.DB.Exec("UPDATE jobs SET state = 'delivered' WHERE job_id = ?", id); err != nil {
		e.t.Fatal(err)
	}
	boot := payload.Boot{ID: "b1", Time: 100}
	exit, rb := int64(0), false
	r := payload.Result{JobID: id, RunID: ids.NewUUIDv7(), DeviceID: dev, TaskDigest: e.f.Tasks[task], JobDigest: digest, Boot: boot,
		StartedBoot: &boot, State: "finished", StartedAt: &fin, FinishedAt: &fin, Structured: structured, ExitCode: &exit, RebootRequired: &rb}
	resp, err := e.in.Results(e.ctx, dev, []json.RawMessage{e.f.SignAs(e.t, e.key(dev), "RESULT", r)})
	if err != nil || len(resp.Acked) != 1 {
		e.t.Fatalf("result not acked: %v %+v", err, resp)
	}
	return id
}

func pkgUpgrade() map[string]any {
	return map[string]any{"manager": "apt", "scope": "security", "installed": []any{map[string]any{"name": "bash", "from": "1", "to": "2"}},
		"failed": []any{}, "truncated": false, "reboot_required": false, "audit": map[string]any{"interrupted": false, "repaired": false},
		"repos_refused": []any{}, "learned_hosts": []any{}}
}

func wuaInstall() map[string]any {
	return map[string]any{"source_used": "wu", "source_endpoint": nil, "counts": map[string]any{"failed": 0, "installed": 1,
		"not_applicable": 0, "staged_by_os": 0}, "reboot_required": false, "truncated": false,
		"updates": []any{map[string]any{"kb": "KB5000001", "update_id": "00000001-1111-4000-8000-000000000000", "result": "installed"}}}
}

// current lists a device's installed rows as "name arch version first since baseline".
func (e *env) current(dev string) []string {
	e.t.Helper()
	rows, err := e.f.DB.Query(`SELECT name, arch, version, first_seen_at, version_since, baseline FROM device_software
		WHERE device_id = ? AND removed_at IS NULL ORDER BY name, arch, version`, dev)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n, a, v string
		var first, since int64
		var b bool
		rows.Scan(&n, &a, &v, &first, &since, &b)
		out = append(out, fmt.Sprintf("%s %s %s %d %d %v", n, a, v, (first-e.t0)/1000, (since-e.t0)/1000, b))
	}
	return out
}

// history lists a device's changes oldest first as "name arch change from to seq".
func (e *env) history(dev string) []string {
	e.t.Helper()
	cs, err := software.History(e.ctx, e.f.DB, dev, 0, 0)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []string
	for i := len(cs) - 1; i >= 0; i-- {
		c := cs[i]
		out = append(out, fmt.Sprintf("%s %s %s %s>%s %d", c.Name, c.Arch, c.Change, c.From, c.To, c.InventorySeq))
	}
	return out
}

func same(t *testing.T, what string, got, want []string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("%s:\n%s\nwant:\n%s", what, strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestPackages: baseline without change rows; upgrade, downgrade, removal, install, reinstall (first seen kept); the
// same name in two architectures kept apart; rpm-style kernels side by side; an inventory without the section, or
// with an older seq, changes nothing; a cut list removes nothing.
func TestPackages(t *testing.T) {
	e := newEnv(t)
	e.inventory(e.lin, 1, pkgs(false, "bash amd64 5.1-6", "vim amd64 2:9.0-1", "libc6 amd64 2.39-0", "libc6 i386 2.39-0",
		"kernel-core x86_64 5.14.0-362", "kernel-core x86_64 5.14.0-427"))
	same(t, "baseline", e.current(e.lin), []string{"bash amd64 5.1-6 1 1 true", "kernel-core x86_64 5.14.0-362 1 1 true",
		"kernel-core x86_64 5.14.0-427 1 1 true", "libc6 amd64 2.39-0 1 1 true", "libc6 i386 2.39-0 1 1 true", "vim amd64 2:9.0-1 1 1 true"})
	same(t, "baseline history", e.history(e.lin), nil)

	e.inventory(e.lin, 2, pkgs(false, "bash amd64 5.2-1", "curl amd64 8.5.0-2", "libc6 amd64 2.39-0",
		"kernel-core x86_64 5.14.0-427", "kernel-core x86_64 5.14.0-503"))
	same(t, "after 2", e.history(e.lin), []string{
		"bash amd64 upgraded 5.1-6>5.2-1 2", "curl amd64 installed >8.5.0-2 2",
		"kernel-core x86_64 installed >5.14.0-503 2", "kernel-core x86_64 removed 5.14.0-362> 2",
		"libc6 i386 removed 2.39-0> 2", "vim amd64 removed 2:9.0-1> 2"})

	e.inventory(e.lin, 3, map[string]any{}) // a client older than packages: nothing changes
	e.inventory(e.lin, 4, pkgs(false, "bash amd64 5.1-6", "curl amd64 8.5.0-2", "libc6 amd64 2.39-0", "vim amd64 2:9.0-1",
		"kernel-core x86_64 5.14.0-427", "kernel-core x86_64 5.14.0-503"))
	same(t, "after 4", e.current(e.lin), []string{"bash amd64 5.1-6 1 4 true", "curl amd64 8.5.0-2 2 2 false",
		"kernel-core x86_64 5.14.0-427 1 1 true", "kernel-core x86_64 5.14.0-503 1 2 false", "libc6 amd64 2.39-0 1 1 true",
		"vim amd64 2:9.0-1 1 4 true"})
	h := e.history(e.lin)
	same(t, "after 4", h[6:], []string{"bash amd64 downgraded 5.2-1>5.1-6 4", "vim amd64 installed >2:9.0-1 4"})

	// A cut list: curl and the kernels aren't listed but aren't removed; bash's upgrade is seen.
	e.inventory(e.lin, 5, pkgs(true, "bash amd64 5.2-1", "libc6 amd64 2.39-0", "vim amd64 2:9.0-1"))
	same(t, "truncated", e.history(e.lin)[8:], []string{"bash amd64 upgraded 5.1-6>5.2-1 5"})
	var trunc bool
	var items int
	e.f.DB.QueryRow("SELECT truncated, items FROM device_software_state WHERE device_id = ? AND kind = 'pkg'", e.lin).Scan(&trunc, &items)
	if !trunc || items != 3 || len(e.current(e.lin)) != 6 {
		t.Fatalf("truncated state %v %d %v", trunc, items, e.current(e.lin))
	}
	// The same list again: no rows.
	n := len(e.history(e.lin))
	e.inventory(e.lin, 6, pkgs(false, "bash amd64 5.2-1", "libc6 amd64 2.39-0", "vim amd64 2:9.0-1",
		"curl amd64 8.5.0-2", "kernel-core x86_64 5.14.0-427", "kernel-core x86_64 5.14.0-503"))
	if got := len(e.history(e.lin)); got != n {
		t.Fatalf("unchanged list wrote %d rows", got-n)
	}
	// A seq at or below the processed one (the intake answers need_full before this; Backfill can race it).
	cur := e.current(e.lin)
	if err := db.Tx(e.ctx, e.f.DB, func(tx *sql.Tx) error {
		return software.Inventory(e.ctx, tx, e.lin, 6, e.at(7), []byte(`{"packages":[{"name":"zsh","arch":"amd64","version":"5.9-6"}]}`))
	}); err != nil {
		t.Fatal(err)
	}
	if len(e.history(e.lin)) != n || strings.Join(e.current(e.lin), ",") != strings.Join(cur, ",") {
		t.Fatal("an old seq changed the state")
	}
}

// TestProgramsAndLikelyBy: programs with the same name in both registry views kept apart, an upgrade, a publisher
// change without a change row; a wua.install finished between two inventories is the likely job, one after isn't;
// for packages a pkg.upgrade whose RESULT arrives after the inventory is still linked (read time); the other kind's
// jobs never are.
func TestProgramsAndLikelyBy(t *testing.T) {
	e := newEnv(t)
	vc := func(src, ver string) map[string]any {
		return map[string]any{"name": "Microsoft Visual C++ 2015-2022 Redistributable", "version": ver, "publisher": "Microsoft Corporation",
			"source": src}
	}
	zip := map[string]any{"name": "7-Zip 24.08 (x64)", "version": "24.08", "publisher": "Igor Pavlov", "source": "hklm"}
	e.inventory(e.win, 1, progs(vc("hklm", "14.38.33135.0"), vc("hklm_wow6432", "14.38.33135.0"), zip))
	j1 := e.result("lab.wua.install", e.win, e.at(1)+500, wuaInstall())
	e.result("lab.wua.install", e.win, e.at(2)+500, wuaInstall()) // after inventory 2
	e.result("lab.pkg.upgrade", e.lin, e.at(1)-500, pkgUpgrade()) // another device and kind (before its own window)
	zip2 := map[string]any{"name": "7-Zip 24.08 (x64)", "version": "24.08", "publisher": "Igor Pavlov (7-zip.org)", "source": "hklm",
		"install_date": "20241201"}
	e.inventory(e.win, 2, progs(vc("hklm", "14.40.33810.0"), vc("hklm_wow6432", "14.38.33135.0"), zip2,
		map[string]any{"name": "Notepad++ (64-bit x64)", "source": "hklm"}))
	cs, err := software.History(e.ctx, e.f.DB, e.win, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 2 {
		t.Fatalf("changes %+v", cs)
	}
	sort.Slice(cs, func(i, j int) bool { return cs[i].Name < cs[j].Name })
	if c := cs[0]; c.Arch != "hklm" || c.Change != software.ChangeUpgraded || c.From != "14.38.33135.0" || c.To != "14.40.33810.0" ||
		c.LikelyJob != j1 || c.LikelyAction != "wua.install" || c.PrevSeenAt != e.at(1) || c.SeenAt != e.at(2) || c.Hostname != "WIN11-HOST" {
		t.Fatalf("upgrade %+v (want job %s)", c, j1)
	}
	if c := cs[1]; c.Name != "Notepad++ (64-bit x64)" || c.Change != software.ChangeInstalled || c.To != "" || c.LikelyJob != j1 {
		t.Fatalf("installed %+v", c)
	}
	d, err := software.Device(e.ctx, e.f.DB, e.win)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Items) != 4 || len(d.Lists) != 1 || d.Lists[0].Kind != software.KindProgram || d.Lists[0].BaselineAt != e.at(1) ||
		d.Lists[0].SeenAt != e.at(2) || d.Lists[0].Items != 4 {
		t.Fatalf("device %+v", d)
	}
	for _, it := range d.Items {
		if it.Name == "7-Zip 24.08 (x64)" && (it.Publisher != "Igor Pavlov (7-zip.org)" || it.InstallDate != "20241201" || !it.Baseline ||
			it.VersionSince != e.at(1)) {
			t.Fatalf("publisher change %+v", it)
		}
	}

	// Packages: inventory first, the pkg.upgrade RESULT after it.
	e.inventory(e.lin, 1, pkgs(false, "bash amd64 5.1-6"))
	e.inventory(e.lin, 2, pkgs(false, "bash amd64 5.2-1"))
	if cs, _ := software.History(e.ctx, e.f.DB, e.lin, 0, 0); len(cs) != 1 || cs[0].LikelyJob != "" {
		t.Fatalf("before the result %+v", cs)
	}
	ju := e.result("lab.pkg.upgrade", e.lin, e.at(2)-100, pkgUpgrade())
	if cs, _ := software.History(e.ctx, e.f.DB, e.lin, 0, 0); len(cs) != 1 || cs[0].LikelyJob != ju || cs[0].LikelyAction != "pkg.upgrade" {
		t.Fatalf("after the result %+v", cs)
	}
}

// TestReadAPI: Fleet (versions with device counts, filters, kinds), Devices, Device for an unknown device, History
// paging, TitleHistory and Recent; a hostile name is kept as data.
func TestReadAPI(t *testing.T) {
	e := newEnv(t)
	third, k3 := e.f.AddDevice(t, "web-02", "ubuntu")
	e.inventory(e.lin, 1, pkgs(false, "bash amd64 5.1-6", "openssl amd64 3.0.13-0ubuntu3.4", "libc6 amd64 2.39-0", "libc6 i386 2.39-0"))
	e.inventory(e.lin, 2, pkgs(false, "bash amd64 5.2-1", "openssl amd64 3.0.13-0ubuntu3.4", "libc6 amd64 2.39-0", "libc6 i386 2.39-0"))
	envl := e.f.SignAs(t, k3, "INVENTORY", payload.Inventory{DeviceID: third, Seq: 1, Kind: "full", CollectedAt: e.at(3), Boot: payload.Boot{ID: "b", Time: 1},
		Sections: pkgs(false, "bash amd64 5.2-1", "openssl amd64 3.0.13-0ubuntu3.10", "libc6 amd64 2.39-0")})
	if _, err := e.in.Inventory(e.ctx, third, envl); err != nil {
		t.Fatal(err)
	}
	e.inventory(e.win, 1, progs(map[string]any{"name": `<script>alert(1)</script> "Tool"`, "source": "hklm"}))

	all, err := software.Fleet(e.ctx, e.f.DB, software.FleetFilter{})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, ti := range all {
		var vs []string
		for _, v := range ti.Versions {
			vs = append(vs, fmt.Sprintf("%s=%d", v.Version, v.Devices))
		}
		got = append(got, fmt.Sprintf("%s %s %d [%s]", ti.Kind, ti.Name, ti.Devices, strings.Join(vs, " ")))
	}
	same(t, "fleet", got, []string{"pkg bash 2 [5.2-1=2]", "pkg libc6 2 [2.39-0=2]",
		"pkg openssl 2 [3.0.13-0ubuntu3.10=1 3.0.13-0ubuntu3.4=1]", `program <script>alert(1)</script> "Tool" 1 [=1]`})
	f, _ := software.Fleet(e.ctx, e.f.DB, software.FleetFilter{Kind: software.KindPkg, Search: "SSL"})
	if len(f) != 1 || f[0].Name != "openssl" {
		t.Fatalf("filtered %+v", f)
	}
	if f, _ := software.Fleet(e.ctx, e.f.DB, software.FleetFilter{Search: "%"}); len(f) != 0 {
		t.Fatalf("%% matched %+v", f)
	}
	ins, err := software.Devices(e.ctx, e.f.DB, software.KindPkg, "libc6")
	if err != nil || len(ins) != 3 || ins[0].Hostname != "test" || ins[0].Arch != "amd64" || ins[1].Arch != "i386" || ins[2].Hostname != "web-02" ||
		ins[2].OSFamily != "ubuntu" {
		t.Fatalf("devices %v %+v", err, ins)
	}
	if _, err := software.Device(e.ctx, e.f.DB, "01928f3e-0000-7000-8000-0000000000dd"); !errors.Is(err, software.ErrNotFound) {
		t.Fatalf("unknown device: %v", err)
	}
	if d, err := software.Device(e.ctx, e.f.DB, e.lin); err != nil || len(d.Items) != 4 || d.Items[0].Name != "bash" {
		t.Fatalf("device %v %+v", err, d)
	}
	// History paging, TitleHistory, Recent.
	e.inventory(e.lin, 3, pkgs(false, "bash amd64 5.2-1", "openssl amd64 3.0.13-0ubuntu3.10", "libc6 amd64 2.39-0"))
	h1, _ := software.History(e.ctx, e.f.DB, e.lin, 2, 0)
	h2, _ := software.History(e.ctx, e.f.DB, e.lin, 2, h1[1].ID)
	if len(h1) != 2 || len(h2) != 1 || h2[0].Name != "bash" || h1[0].InventorySeq != 3 {
		t.Fatalf("paging %+v %+v", h1, h2)
	}
	th, _ := software.TitleHistory(e.ctx, e.f.DB, software.KindPkg, "openssl", 0)
	if len(th) != 1 || th[0].Change != software.ChangeUpgraded || th[0].Hostname != "test" {
		t.Fatalf("title history %+v", th)
	}
	if r, _ := software.Recent(e.ctx, e.f.DB, e.at(3), 0); len(r) != 2 || r[0].SeenAt != e.at(3) {
		t.Fatalf("recent %+v", r)
	}
	if r, _ := software.Recent(e.ctx, e.f.DB, 0, 1); len(r) != 1 {
		t.Fatalf("recent limit %+v", r)
	}
}

func snapshot(t *testing.T, d *sql.DB) string {
	var b strings.Builder
	for _, q := range []string{
		"SELECT device_id, kind, name, arch, version, publisher, install_date, removed_at IS NULL FROM device_software WHERE removed_at IS NULL ORDER BY device_id, kind, name, arch, version",
		"SELECT device_id, kind, inventory_seq, seen_at, truncated, items FROM device_software_state ORDER BY device_id, kind",
		"SELECT job_id, device_id, kind, action, finished_at FROM software_jobs ORDER BY job_id",
	} {
		rows, err := d.Query(q)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			v := make([]any, len(cols))
			p := make([]any, len(cols))
			for i := range v {
				p[i] = &v[i]
			}
			rows.Scan(p...)
			for _, x := range v {
				if bs, ok := x.([]byte); ok {
					x = string(bs)
				}
				fmt.Fprintf(&b, "%v|", x)
			}
			b.WriteString("\n")
		}
		rows.Close()
		b.WriteString("--\n")
	}
	return b.String()
}

// adminDB opens the test database with the privileged test account (under MMP_TEST_GRANTS=1 the fixture's handle is
// the run-time account, which may not delete these rows).
func adminDB(t *testing.T, dsn string) *sql.DB {
	base := strings.TrimSuffix(os.Getenv("MMP_TEST_DSN"), "/") + "/"
	d, err := sql.Open("mysql", base+dsn[strings.LastIndex(dsn, "/")+1:])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

// TestBackfill: the current lists and the jobs built by the intake, wiped, are rebuilt the same from
// inventory_latest and job_results (history starts again at the stored inventory: its rows are the baseline); a
// second run does nothing; a device whose stored inventory has no software section isn't read.
func TestBackfill(t *testing.T) {
	e := newEnv(t)
	e.inventory(e.lin, 1, pkgs(false, "bash amd64 5.1-6", "vim amd64 2:9.0-1"))
	e.result("lab.pkg.upgrade", e.lin, e.at(1)+10, pkgUpgrade())
	e.inventory(e.lin, 2, pkgs(false, "bash amd64 5.2-1", "vim amd64 2:9.0-1", "curl amd64 8.5.0-2"))
	e.inventory(e.win, 1, progs(map[string]any{"name": "7-Zip 24.08 (x64)", "version": "24.08", "source": "hklm", "publisher": "Igor Pavlov"}))
	e.result("lab.wua.install", e.win, e.at(1)+10, wuaInstall())
	third, k3 := e.f.AddDevice(t, "old-client", "ubuntu")
	if _, err := e.in.Inventory(e.ctx, third, e.f.SignAs(t, k3, "INVENTORY", payload.Inventory{DeviceID: third, Seq: 1, Kind: "full",
		CollectedAt: e.at(1), Boot: payload.Boot{ID: "b", Time: 1}, Sections: map[string]any{"os": map[string]any{}}})); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, e.f.DB)
	admin := adminDB(t, e.f.DSN)
	for _, tb := range []string{"device_software", "device_software_state", "software_changes", "software_jobs"} {
		if _, err := admin.Exec("DELETE FROM " + tb); err != nil {
			t.Fatal(err)
		}
	}
	st, err := software.Backfill(e.ctx, e.f.DB)
	if err != nil || st.Inventories != 2 || st.Jobs != 2 {
		t.Fatalf("backfill %v %+v", err, st)
	}
	if after := snapshot(t, e.f.DB); after != before {
		t.Fatalf("backfill differs:\n%s\nwant:\n%s", after, before)
	}
	var baseline int
	e.f.DB.QueryRow("SELECT COUNT(*) FROM device_software WHERE device_id = ? AND baseline = 1", e.lin).Scan(&baseline)
	if baseline != 3 {
		t.Fatalf("backfilled rows aren't the baseline: %d", baseline)
	}
	st, err = software.Backfill(e.ctx, e.f.DB)
	if err != nil || st != (software.BackfillStats{}) {
		t.Fatalf("second run: %v %+v", err, st)
	}
	if after := snapshot(t, e.f.DB); after != before {
		t.Fatal("second run changed the state")
	}
}

func TestCompare(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"5.2-1", "5.1-6", 1}, {"1:1.0", "2.0", 1}, {"1.0~rc1", "1.0", -1}, {"1.0", "1.0+b1", -1}, {"1.10", "1.9", 1},
		{"2.39-0ubuntu8.3", "2.39-0ubuntu8.10", -1}, {"14.40.33810.0", "14.38.33135.0", 1}, {"1.0", "1.0", 0}, {"1.01", "1.1", 0},
		{"5.14.0-503.el9", "5.14.0-427.el9", 1}, {"1.0a", "1.0", 1}, {"1.0-1", "1.0", 1}, {"", "1", -1}, {"24.08", "24.08", 0},
		{"99999999999999999999.1", "99999999999999999998.9", 1},
	} {
		if got := software.Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := software.Compare(c.b, c.a); got != -c.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", c.b, c.a, got, -c.want)
		}
	}
}

// TestLargeInventory: 2,500 packages through the intake (the baseline), then the same list with 50 upgrades and 10
// removals; the times are logged.
func TestLargeInventory(t *testing.T) {
	e := newEnv(t)
	list := func(upgraded, removed int) []string {
		var l []string
		for i := range 2500 {
			if i < removed {
				continue
			}
			v := "1.0-1"
			if i >= 2500-upgraded {
				v = "1.0-2"
			}
			l = append(l, fmt.Sprintf("package-%04d amd64 %s", i, v))
		}
		return l
	}
	start := time.Now()
	e.inventory(e.lin, 1, pkgs(false, list(0, 0)...))
	t1 := time.Since(start)
	start = time.Now()
	e.inventory(e.lin, 2, pkgs(false, list(50, 10)...))
	t2 := time.Since(start)
	t.Logf("2,500 packages: baseline %v, next inventory with 60 changes %v", t1, t2)
	var cur, ch int
	e.f.DB.QueryRow("SELECT COUNT(*) FROM device_software WHERE device_id = ? AND removed_at IS NULL", e.lin).Scan(&cur)
	e.f.DB.QueryRow("SELECT COUNT(*) FROM software_changes WHERE device_id = ?", e.lin).Scan(&ch)
	if cur != 2490 || ch != 60 {
		t.Fatalf("%d installed, %d changes", cur, ch)
	}
}
