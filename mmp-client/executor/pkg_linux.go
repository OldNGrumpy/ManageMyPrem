// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"mmp/client/actions/pkg"
	"mmp/client/egress"
	"mmp/client/executor/store"
	"mmp/client/repos"
	"mmp/common/payload"
)

// PkgActions are pkg.list_updates and pkg.upgrade (LLD Client 8.4) on this executor: network steps in transient
// units through mmp-egress in repo mode (proxy is mmp-egress's listen address).
func (x *Executor) PkgActions(proxy string) map[string]*pkg.Action {
	out := map[string]*pkg.Action{}
	for _, name := range []string{"pkg.list_updates", "pkg.upgrade"} {
		out[name] = &pkg.Action{Name: name, Detect: detectManager,
			Open:      func(run string) (pkg.Session, error) { return x.newPkgSession(run, proxy) },
			Freshness: func() []repos.Refused { _, r := repos.Freshness("", x.freshness(), time.Now().Unix()); return r },
			Exists:    func(p string) bool { _, err := os.Stat(p); return err == nil },
			Remove: func(glob string) {
				m, _ := filepath.Glob(glob)
				for _, f := range m {
					os.Remove(f)
				}
			}}
	}
	return out
}

// RepoSection is the INVENTORY repos section (LLD Client 7.4, Common 5.13): every repo with its content age, class
// and signature; nil when there is no package manager cache to read.
func (x *Executor) RepoSection() map[string]any {
	rs, _ := repos.Freshness("", x.freshness(), time.Now().Unix())
	if len(rs) == 0 {
		return map[string]any{}
	}
	b, _ := json.Marshal(rs)
	var list []any
	json.Unmarshal(b, &list)
	return map[string]any{"repos": list}
}

func detectManager() string {
	for _, m := range []struct{ bin, name string }{{"/usr/bin/apt-get", "apt"}, {"/usr/bin/dnf", "dnf"}, {"/usr/bin/zypper", "zypper"}} {
		if _, err := os.Stat(m.bin); err == nil {
			return m.name
		}
	}
	return ""
}

func (x *Executor) egressRules() *payload.EgressRules {
	_, items, err := store.ActiveConfig(x.Store.DB, "egress_rules")
	if err != nil || len(items) != 1 {
		return nil
	}
	var e payload.EgressRules
	if json.Unmarshal(items[0].Body, &e) != nil {
		return nil
	}
	return &e
}

func (x *Executor) freshness() *payload.Freshness {
	if e := x.egressRules(); e != nil {
		return e.Freshness
	}
	return nil
}

// pkgSession is one pkg.* run: a root-only task directory with the proxy environment file (D26: the credentials
// never appear on a command line), one transient unit per network step registered with mmp-egress (mode repo).
type pkgSession struct {
	x                *Executor
	run, dir         string
	user, pass, envf string
	proxy            string
	n                int
}

func (x *Executor) newPkgSession(run, proxy string) (*pkgSession, error) {
	if x.EgressControl == "" {
		return nil, errors.New("no mmp-egress")
	}
	if err := x.PushEgressRules(x.EgressControl); err != nil {
		return nil, err
	}
	dir := filepath.Join(x.Dir, "tasks", run)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &pkgSession{x: x, run: run, dir: dir, user: "p" + run[:min(len(run), 24)], pass: random(16), proxy: proxy}
	s.envf = filepath.Join(dir, "proxy.env")
	u := "http://" + s.user + ":" + s.pass + "@" + proxy
	env := fmt.Sprintf("http_proxy=%s\nhttps_proxy=%s\nHTTP_PROXY=%s\nHTTPS_PROXY=%s\nno_proxy=\n", u, u, u, u)
	if err := os.WriteFile(s.envf, []byte(env), 0o600); err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	return s, nil
}

func (s *pkgSession) Dir() string { return s.dir }

func (s *pkgSession) WriteFile(name, content string) (string, error) {
	p := filepath.Join(s.dir, filepath.Base(name))
	return p, os.WriteFile(p, []byte(content), 0o600)
}

// Run runs one step as a transient unit of PID 1 (--wait). Network steps reach the repositories through mmp-egress
// with the session's proxy credentials; local steps (dpkg-query, apt-get -s, dnf check-update, dpkg --configure -a)
// have no network at all. Since slice 12 local steps run as units too (N346): the executor's own unit is
// ProtectSystem=strict (N241), so a package manager inside it couldn't write its locks, caches and logs.
func (s *pkgSession) Run(ctx context.Context, st pkg.Step) pkg.StepResult {
	s.n++
	unit := fmt.Sprintf("mmp-task-%s-%d.service", s.run, s.n)
	if st.Network {
		if err := egress.Call(s.x.EgressControl, egress.OpRegister, egress.Task{User: s.user, Pass: s.pass, RunID: s.run, Mode: "repo",
			ExpiresAt: time.Now().Add(6 * time.Hour).Unix(), Unit: unit, UID: 0}); err != nil {
			return pkg.StepResult{Err: err}
		}
	}
	outf := filepath.Join(s.dir, fmt.Sprintf("step-%d.out", s.n))
	errf := filepath.Join(s.dir, fmt.Sprintf("step-%d.err", s.n))
	cmd := exec.CommandContext(ctx, "/usr/bin/systemd-run", pkgUnitArgs(unit, s.envf, outf, errf, st)...)
	var sr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &sr, &sr
	err := cmd.Run()
	o, _ := os.ReadFile(outf)
	e, _ := os.ReadFile(errf)
	res := pkg.StepResult{Stdout: string(o), Stderr: string(e)}
	if msg := strings.TrimSpace(sr.String()); msg != "" { // systemd-run's own messages ("Failed to start ...")
		res.Stderr = strings.TrimSpace(res.Stderr + "\n" + msg)
	}
	return stepExit(res, err)
}

// pkgUnitArgs are the systemd-run arguments of a network step. No --pipe: it hands the executor's stdio to PID 1
// over D-Bus, and on SELinux systems dbus-broker (system_dbusd_t) may not take fds of unconfined_service_t, so the
// call fails with "Connection reset by peer" (rhel-host, 23 Nov). PID 1 opens the output files itself, like the
// script runner (run/linux); --wait still returns the command's exit status.
func pkgUnitArgs(unit, envf, outf, errf string, st pkg.Step) []string {
	args := []string{"--unit", unit, "--wait", "--collect", "--quiet", "--property=IPAddressDeny=any"}
	if st.Network { // only mmp-egress on localhost, with the session's proxy credentials
		args = append(args, "--property=IPAddressAllow=localhost", "--property=EnvironmentFile="+envf)
	}
	args = append(args, "--property=PrivateTmp=yes", "--property=LimitCORE=0", // N152
		"--property=StandardInput=null", "--property=StandardOutput=file:"+outf, "--property=StandardError=file:"+errf,
		"--setenv=LC_ALL=C")
	for _, e := range st.Env {
		args = append(args, "--setenv="+e)
	}
	args = append(args, "--")
	for _, a := range st.Argv {
		args = append(args, unitArg(a))
	}
	return args
}

// unitArg escapes "$" for a command line systemd-run hands to PID 1: ExecStart expands $NAME and ${NAME} from the
// unit's environment (systemd-run's default), so dpkg-query's -f=${Package} ${Version} became " " and every package
// read back as not installed (an upgrade reported all its packages as failed). "$$" is a literal
// "$" on every systemd version (--expand-environment=no needs 254 or newer).
func unitArg(s string) string { return strings.ReplaceAll(s, "$", "$$") }

func stepExit(res pkg.StepResult, err error) pkg.StepResult {
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		res.Exit = ee.ExitCode()
	case err != nil:
		res.Err = err
	}
	return res
}

func (s *pkgSession) Learned() []string {
	var info struct {
		Learned []string `json:"learned_hosts"`
	}
	egress.CallOut(s.x.EgressControl, egress.OpTaskInfo, map[string]string{"run_id": s.run}, &info)
	return info.Learned
}

func (s *pkgSession) Close() {
	egress.Call(s.x.EgressControl, egress.OpUnregister, map[string]string{"run_id": s.run})
	os.RemoveAll(s.dir)
}
