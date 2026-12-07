// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package pkg

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"mmp/client/actions"
	"mmp/client/repos"
	"mmp/common/canon"
	"mmp/common/payload"
	"mmp/common/refusal"
	"mmp/common/schema"
)

// fake is a Session that answers by the first argv words and records the steps.
type fake struct {
	answers map[string]StepResult
	steps   []Step
	learned []string
	state   map[string]string // dpkg-query / rpm -qa output, switched by the upgrade step
	after   string
	files   map[string]string
}

func (f *fake) Dir() string { return "/tmp/x" }
func (f *fake) WriteFile(name, c string) (string, error) {
	if f.files == nil {
		f.files = map[string]string{}
	}
	f.files[name] = c
	return "/tmp/x/" + name, nil
}
func (f *fake) Learned() []string { return f.learned }
func (f *fake) Close()            {}
func (f *fake) Run(_ context.Context, s Step) StepResult {
	f.steps = append(f.steps, s)
	k := strings.Join(s.Argv, " ")
	for prefix, r := range f.answers {
		if strings.HasPrefix(k, prefix) {
			if f.after != "" && strings.HasPrefix(k, f.after) {
				f.state["now"] = f.state["after"]
			}
			return r
		}
	}
	if strings.HasPrefix(k, "dpkg-query") || strings.HasPrefix(k, "rpm -qa") {
		return StepResult{Stdout: f.state["now"]}
	}
	return StepResult{}
}

func check(t *testing.T, action string, o actions.Outcome) map[string]any {
	t.Helper()
	b, _ := canon.Marshal(o.Structured)
	v, _ := canon.Parse(b)
	if code, path := schema.Structured(action, v); code != refusal.OK {
		t.Fatalf("%s structured fails its schema at %s: %s", action, path, b)
	}
	return o.Structured
}

const aptSim = `NOTE: This is only a simulation!
Inst openssl [3.0.13-0ubuntu3.5] (3.0.13-0ubuntu3.6 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Inst linux-image-6.8.0-90-generic (6.8.0-90.91 Ubuntu:24.04/noble-updates [amd64])
Inst curl [8.5.0-2ubuntu10.5] (8.5.0-2ubuntu10.6 Ubuntu:24.04/noble-updates [amd64]) []
Conf openssl (3.0.13-0ubuntu3.6 Ubuntu:24.04/noble-updates [amd64])
`

func TestAptListAndUpgrade(t *testing.T) {
	f := &fake{answers: map[string]StepResult{"apt-get -s": {Stdout: aptSim}, "apt-get -y": {}}, learned: []string{"http://mirror.example.net"},
		state: map[string]string{"now": "openssl 3.0.13-0ubuntu3.5\ncurl 8.5.0-2ubuntu10.5\n", "after": "openssl 3.0.13-0ubuntu3.6\ncurl 8.5.0-2ubuntu10.5\n"}, after: "apt-get -y"}
	reboot := true
	a := &Action{Name: "pkg.list_updates", Detect: func() string { return "apt" }, Open: func(string) (Session, error) { return f, nil },
		Exists: func(string) bool { return reboot }, Now: time.Now}
	s := check(t, "pkg.list_updates", a.Run(context.Background(), actions.Request{RunID: "r"}))
	ups := s["updates"].([]any)
	if len(ups) != 3 || ups[2].(map[string]any)["name"] != "openssl" || ups[2].(map[string]any)["security"] != true ||
		ups[1].(map[string]any)["from"] != nil || s["learned_hosts"].([]any)[0] != "http://mirror.example.net" {
		t.Fatalf("list %+v", s)
	}
	if !f.steps[0].Network || f.steps[0].Argv[len(f.steps[0].Argv)-1] != "update" || f.steps[1].Network {
		t.Fatalf("steps %+v", f.steps)
	}
	a.Name = "pkg.upgrade"
	f.steps = nil
	o := a.Run(context.Background(), actions.Request{RunID: "r", Params: map[string]any{"scope": "security"}})
	s = check(t, "pkg.upgrade", o)
	inst := s["installed"].([]any)
	if o.Failed || len(inst) != 1 || inst[0].(map[string]any)["to"] != "3.0.13-0ubuntu3.6" || s["reboot_required"] != true || len(s["failed"].([]any)) != 0 {
		t.Fatalf("upgrade %+v %+v", o, s)
	}
	var up Step
	for _, st := range f.steps {
		if st.Argv[0] == "apt-get" && st.Argv[1] == "-y" {
			up = st
		}
	}
	if strings.Join(up.Argv[len(up.Argv)-3:], " ") != "install --only-upgrade openssl" || !up.Network {
		t.Fatalf("security upgrade step %v", up.Argv)
	}
}

func TestLockedAndFreshness(t *testing.T) {
	f := &fake{answers: map[string]StepResult{"apt-get -q": {Exit: 100, Stderr: "E: Could not get lock /var/lib/apt/lists/lock"}}, state: map[string]string{}}
	a := &Action{Name: "pkg.upgrade", Detect: func() string { return "apt" }, Open: func(string) (Session, error) { return f, nil }}
	o := a.Run(context.Background(), actions.Request{RunID: "r", Params: map[string]any{"scope": "all"}})
	if s := check(t, "pkg.upgrade", o); !o.Failed || s["reason"] != "package_manager_locked" {
		t.Fatalf("locked %+v", s)
	}
	// apt (N271): no Acquire::Max-ValidTime; a refused suite fails the task (apt can't leave one source out).
	f = &fake{answers: map[string]StepResult{"apt-get -q": {}}, state: map[string]string{}}
	a = &Action{Name: "pkg.list_updates", Detect: func() string { return "apt" }, Open: func(string) (Session, error) { return f, nil },
		Freshness: func() []repos.Refused { return []repos.Refused{{ID: "x_ubuntu_dists_noble-updates", Reason: "stale"}} }}
	o = a.Run(context.Background(), actions.Request{RunID: "r"})
	if s := check(t, "pkg.list_updates", o); !o.Failed || s["reason"] != "repo_stale" || len(s["repos_refused"].([]any)) != 1 {
		t.Fatalf("apt stale %+v", s)
	}
	if c := f.files["apt.conf"]; c == "" || strings.Contains(c, "Max-ValidTime") {
		t.Fatalf("apt.conf %q", c)
	}
	// zypper with a stale update repo: refused for the task.
	f = &fake{answers: map[string]StepResult{"zypper --non-interactive refresh": {}}, state: map[string]string{}}
	a = &Action{Name: "pkg.list_updates", Detect: func() string { return "zypper" }, Open: func(string) (Session, error) { return f, nil },
		Freshness: func() []repos.Refused { return []repos.Refused{{ID: "repo-update", Reason: "stale"}} }, Remove: func(string) {}}
	o = a.Run(context.Background(), actions.Request{RunID: "r"})
	if s := check(t, "pkg.list_updates", o); !o.Failed || s["reason"] != "repo_stale" || len(s["repos_refused"].([]any)) != 1 {
		t.Fatalf("zypper stale %+v", s)
	}
	// dnf leaves the stale repo out, with security info.
	f = &fake{answers: map[string]StepResult{"dnf -q -y": {}, "dnf -q -C --disablerepo=baseos check-update": {Exit: 100,
		Stdout: "\nopenssl-libs.x86_64    1:3.2.2-6.el9_5.1    appstream\nkernel.x86_64   5.14.0-570.el9   appstream\n"},
		"dnf -q -C --disablerepo=baseos updateinfo": {Stdout: "RHSA-2026:1234 Important/Sec. openssl-libs-1:3.2.2-6.el9_5.1.x86_64\n"}},
		state: map[string]string{"now": "openssl-libs.x86_64 1:3.2.2-6.el9_5\nkernel.x86_64 0:5.14.0-503.el9\n"}}
	a = &Action{Name: "pkg.list_updates", Detect: func() string { return "dnf" }, Open: func(string) (Session, error) { return f, nil },
		Freshness: func() []repos.Refused { return []repos.Refused{{ID: "baseos", Reason: "stale"}} }}
	o = a.Run(context.Background(), actions.Request{RunID: "r"})
	s := check(t, "pkg.list_updates", o)
	ups := s["updates"].([]any)
	if o.Failed || len(ups) != 2 || ups[1].(map[string]any)["security"] != true || ups[0].(map[string]any)["from"] != "5.14.0-503.el9" {
		t.Fatalf("dnf %+v", s)
	}
}

func TestNoManager(t *testing.T) {
	a := &Action{Name: "pkg.list_updates", Detect: func() string { return "" }}
	o := a.Run(context.Background(), actions.Request{RunID: "r"})
	if s := check(t, "pkg.list_updates", o); !o.Failed || s["reason"] != "no_package_manager" {
		t.Fatalf("%+v", s)
	}
}

// TestDeclarationsAreValidManifests: a TASK that repeats an action's declaration must pass the TASK schema, or no
// manifest can ever match it (slice 9b lab: packages max_items 500 was above Common 5.4.1's 1..256).
func TestDeclarationsAreValidManifests(t *testing.T) {
	for _, name := range []string{"pkg.list_updates", "pkg.upgrade"} {
		d := (&Action{Name: name}).Declaration()
		risk := "read-only"
		if name == "pkg.upgrade" {
			risk = "change"
		}
		task := payload.Task{TaskID: "lab." + name, Version: "1.0.0", Name: name, OS: []payload.TaskOS{{Family: "ubuntu", MinVersion: "22.04"}},
			Kind: "builtin", Action: name, Params: d.Params, Risk: risk, Reboot: d.Reboot, Network: d.Network, TimeoutS: 1800,
			Output: payload.TaskOutput{Format: d.Format}}
		b, err := json.Marshal(task)
		if err != nil {
			t.Fatal(err)
		}
		if code, path, err := schema.Validate("TASK", b); code != refusal.OK {
			t.Errorf("%s: declaration as a manifest refused at %s: %v", name, path, err)
		}
	}
}

// counts covers every upgradable package, also those beyond the PkgMaxEntries listed; security only where the manager
// maps advisories (else everything is other); a failed run sends all 0.
func TestListCounts(t *testing.T) {
	var big strings.Builder
	for i := 0; i < 520; i++ {
		suite := "Ubuntu:24.04/noble-updates"
		if i < 12 {
			suite += ", Ubuntu:24.04/noble-security"
		}
		fmt.Fprintf(&big, "Inst pkg%03d [1.0-1] (1.0-2 %s [amd64])\n", i, suite)
	}
	var zyp strings.Builder
	zyp.WriteString("<?xml version='1.0'?>\n<stream><update-status><update-list>\n")
	for i := 0; i < 7; i++ {
		fmt.Fprintf(&zyp, "<update name=\"pkg%d\" edition=\"1.0-2\" edition-old=\"1.0-1\" arch=\"x86_64\" kind=\"package\">\n", i)
	}
	zyp.WriteString("</update-list></update-status></stream>\n")
	for _, c := range []struct {
		name, mgr       string
		answers         map[string]StepResult
		other, security int64
		listed          int
		truncated       bool
		failed          bool
	}{
		{"apt, all listed", "apt", map[string]StepResult{"apt-get -s": {Stdout: aptSim}}, 2, 1, 3, false, false},
		{"apt, 520 found, 500 listed", "apt", map[string]StepResult{"apt-get -s": {Stdout: big.String()}}, 508, 12, 500, true, false},
		{"zypper, security unknown", "zypper", map[string]StepResult{"zypper --non-interactive --no-refresh": {Stdout: zyp.String()}}, 7, 0, 7, false, false},
		{"dnf without updateinfo: security unknown", "dnf", map[string]StepResult{"dnf -q -C check-update": {Exit: 100,
			Stdout: "openssl-libs.x86_64    1:3.2.2-6.el9_5.1    appstream\n"}, "dnf -q -C updateinfo": {Exit: 1}}, 1, 0, 1, false, false},
		{"list failed", "apt", map[string]StepResult{"apt-get -s": {Exit: 100, Stderr: "E: broken"}}, 0, 0, 0, false, true},
		{"no package manager", "", nil, 0, 0, 0, false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &fake{answers: c.answers, state: map[string]string{}}
			a := &Action{Name: "pkg.list_updates", Detect: func() string { return c.mgr }, Open: func(string) (Session, error) { return f, nil },
				Remove: func(string) {}}
			o := a.Run(context.Background(), actions.Request{RunID: "r"})
			s := check(t, "pkg.list_updates", o)
			counts := s["counts"].(map[string]any)
			if o.Failed != c.failed || counts["other"] != c.other || counts["security"] != c.security || len(counts) != 2 ||
				len(s["updates"].([]any)) != c.listed || s["truncated"] != c.truncated {
				t.Fatalf("failed %v, counts %v, listed %d, truncated %v (%s)", o.Failed, counts, len(s["updates"].([]any)), s["truncated"], o.Detail)
			}
		})
	}
	// A count is capped at PkgMaxCount.
	ups := make([]Update, schema.PkgMaxCount+3)
	if c := listCounts(ups, true); c["other"] != int64(schema.PkgMaxCount) || c["security"] != int64(0) {
		t.Fatal(c)
	}
}
