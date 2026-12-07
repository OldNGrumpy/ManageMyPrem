// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package pkg is the built-in pkg.list_updates and pkg.upgrade (LLD Client 8.4) for apt, dnf (4) and zypper. Steps
// that reach the network run in their own transient unit through mmp-egress in repo mode (Session, 7.2: credentials
// only in a root-only environment file, never on a command line); the rest (simulation, version queries, dpkg --audit,
// reboot checks) run in the executor. After the refresh, update repos and apt update suites that are stale (or RPM
// repos unsigned with require_signed_metadata, or apt sources with check-valid-until=no) are refused for the task
// (7.4, N271, E_REPO_STALE): dnf leaves them out, apt and zypper fail.
package pkg

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"mmp/client/actions"
	"mmp/client/repos"
	"mmp/common/payload"
	"mmp/common/schema"
)

// Step is one command. Network steps run in a transient unit with the task's egress credentials.
type Step struct {
	Argv    []string
	Env     []string // non-secret KEY=VALUE
	Network bool
}

// StepResult is a finished step.
type StepResult struct {
	Stdout, Stderr string
	Exit           int
	Err            error // the step couldn't be run at all
}

// Session is one task's run: its directory for non-secret files, its steps, and the hosts mmp-egress learned.
type Session interface {
	Dir() string
	WriteFile(name, content string) (string, error)
	Run(ctx context.Context, s Step) StepResult
	Learned() []string
	Close()
}

// Action is pkg.list_updates or pkg.upgrade.
type Action struct {
	Name      string                              // pkg.list_updates or pkg.upgrade
	Detect    func() string                       // apt, dnf, zypper, or "" (no supported package manager)
	Open      func(runID string) (Session, error) // a Session for the run
	Freshness func() []repos.Refused              // after a refresh: RPM repos refused for package tasks
	Exists    func(path string) bool              // /var/run/reboot-required
	Remove    func(glob string)                   // zypper's cached mirror lists (7.3.1, L10)
	Sleep     func(time.Duration)                 // dnf lock retries
	Now       func() time.Time
}

var (
	pkgPattern = "[a-z0-9][a-z0-9+._:-]{0,127}"
	scopeLen   = int64(8)   // "security", "packages"; a string parameter needs max_len (Common 5.4.1)
	maxPkgs    = int64(250) // Common 5.4.1 allows max_items 1..256; 250 is also pkg.upgrade's result cap (PkgMaxUpgrade)
	// ScopeParam and PackagesParam are pkg.upgrade's parameters (8.4), fixed by the action; manifests repeat them.
	ScopeParam    = payload.ParamSpec{Type: "string", Enum: []string{"security", "all", "packages"}, MaxLen: &scopeLen, Default: "security"}
	PackagesParam = payload.ParamSpec{Type: "string_list", Items: &payload.ItemsSpec{Type: "string", Pattern: &pkgPattern, MaxLen: 128}, MaxItems: &maxPkgs}
)

// Declaration: both run through repo-egress; the upgrade may need a reboot (8.4, 8.6).
func (a *Action) Declaration() actions.Declaration {
	if a.Name == "pkg.upgrade" {
		return actions.Declaration{Reboot: "may", Network: "repo-egress", Format: "json",
			Params: map[string]payload.ParamSpec{"scope": ScopeParam, "packages": PackagesParam}}
	}
	return actions.Declaration{Reboot: "never", Network: "repo-egress", Format: "json", Params: map[string]payload.ParamSpec{}}
}

// Update is one available update.
type Update struct {
	Name, Arch, From, To string
	Security             bool
}

type run struct {
	a        *Action
	ctx      context.Context
	s        Session
	mgr      string
	aptConf  string
	disabled []string // dnf repos refused for this task
	refused  []map[string]any
	secKnown bool
}

// Run runs the action.
func (a *Action) Run(ctx context.Context, req actions.Request) actions.Outcome {
	start := a.now()
	out := actions.Outcome{StartedAt: start.Unix()}
	mgr := a.Detect()
	base := map[string]any{"manager": orApt(mgr), "repos_refused": []any{}, "learned_hosts": []any{}}
	if a.Name == "pkg.upgrade" {
		scope, _ := req.Params["scope"].(string)
		if scope == "" {
			scope = "security"
		}
		base["scope"], base["installed"], base["failed"], base["truncated"], base["reboot_required"] = scope, []any{}, []any{}, false, false
		base["audit"] = map[string]any{"interrupted": false, "repaired": false}
	} else {
		base["updates"], base["security_known"], base["truncated"] = []any{}, false, false
		base["counts"] = listCounts(nil, false) // a failed run: all 0
	}
	fail := func(reason, detail string) actions.Outcome {
		base["reason"] = reason
		out.Failed, out.Exit, out.Detail, out.Structured, out.FinishedAt = true, 1, detail, base, a.now().Unix()
		return out
	}
	if mgr == "" {
		return fail("no_package_manager", "no apt-get, dnf or zypper on this system")
	}
	s, err := a.Open(req.RunID)
	if err != nil {
		return fail("refresh_failed", "egress: "+err.Error())
	}
	defer s.Close()
	r := &run{a: a, ctx: ctx, s: s, mgr: mgr}
	defer func() {
		if l := s.Learned(); len(l) > 0 {
			base["learned_hosts"] = toAny(l)
		}
	}()
	if reason, detail := r.refresh(); reason != "" {
		base["repos_refused"] = r.refusedAny()
		base["learned_hosts"] = toAny(s.Learned())
		return fail(reason, detail)
	}
	base["repos_refused"] = r.refusedAny()
	if a.Name == "pkg.list_updates" {
		ups, reason, detail := r.list()
		if reason != "" {
			return fail(reason, detail)
		}
		var list []any
		for _, u := range ups {
			e := map[string]any{"name": u.Name, "to": u.To, "security": u.Security}
			if u.From != "" {
				e["from"] = u.From
			}
			list = append(list, e)
		}
		base["counts"] = listCounts(ups, r.secKnown) // every upgradable package, before the cut
		base["updates"], base["truncated"] = capList(list, schema.PkgMaxEntries)
		base["security_known"] = r.secKnown
		base["learned_hosts"] = toAny(s.Learned())
		out.Structured, out.FinishedAt = base, a.now().Unix()
		return out
	}
	return r.upgrade(req, base, out, fail)
}

func (a *Action) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func orApt(m string) string {
	if m == "" {
		return "apt"
	}
	return m
}

func toAny(l []string) []any {
	out := []any{}
	for _, x := range l {
		out = append(out, x)
	}
	return out
}

// listCounts is pkg.list_updates' counts: security only when the manager maps advisories to packages, everything else
// other. A count above schema.PkgMaxCount is sent as the cap, which keeps the result valid.
func listCounts(ups []Update, secKnown bool) map[string]any {
	n := map[string]int64{}
	for _, u := range ups {
		n[schema.PkgCountKey(secKnown, u.Security)]++
	}
	counts := map[string]any{}
	for _, k := range schema.PkgCountKeys {
		counts[k] = min(n[k], schema.PkgMaxCount)
	}
	return counts
}

func capList(l []any, n int) ([]any, bool) {
	if l == nil {
		l = []any{}
	}
	if len(l) > n {
		return l[:n], true
	}
	return l, false
}

func (r *run) refusedAny() []any {
	out := []any{}
	for _, x := range r.refused {
		out = append(out, x)
	}
	return out
}

func locked(s string) bool {
	l := strings.ToLower(s)
	return strings.Contains(l, "could not get lock") || strings.Contains(l, "unable to acquire the dpkg") ||
		strings.Contains(l, "waiting for process with pid") || strings.Contains(l, "system management is locked") ||
		strings.Contains(l, "is locked by")
}

func (r *run) aptEnv() []string {
	return []string{"APT_CONFIG=" + r.aptConf, "DEBIAN_FRONTEND=noninteractive", "LC_ALL=C"}
}

func (r *run) dnfRepoArgs() []string {
	var out []string
	for _, d := range r.disabled {
		out = append(out, "--disablerepo="+d)
	}
	return out
}

// refresh updates the metadata through egress (8.4), then applies the RPM freshness rule (7.4).
func (r *run) refresh() (string, string) {
	switch r.mgr {
	case "apt":
		// No Acquire::Max-ValidTime (N271): it applies to every source and refuses Ubuntu's release pocket, whose
		// Date never changes. The per-suite rule below replaces it; Valid-Until stays apt's own check.
		conf := "Acquire::http::Timeout \"30\";\nAcquire::https::Timeout \"30\";\n"
		p, err := r.s.WriteFile("apt.conf", conf)
		if err != nil {
			return "refresh_failed", err.Error()
		}
		r.aptConf = p
		res := r.s.Run(r.ctx, Step{Argv: []string{"apt-get", "-q", "-o", "DPkg::Lock::Timeout=300", "update"}, Env: r.aptEnv(), Network: true})
		if res.Err != nil || res.Exit != 0 || strings.Contains(res.Stdout+res.Stderr, "\nE: ") || strings.HasPrefix(res.Stderr, "E: ") {
			return failReason(res, "refresh_failed"), stepDetail("apt-get update", res)
		}
	case "dnf":
		res := r.retry(Step{Argv: []string{"dnf", "-q", "-y", "--setopt=timeout=15", "makecache", "--refresh"}, Network: true})
		if res.Err != nil || res.Exit != 0 {
			return failReason(res, "refresh_failed"), stepDetail("dnf makecache", res)
		}
	case "zypper":
		if r.a.Remove != nil {
			r.a.Remove("/var/cache/zypp/raw/*/mirrorlist")
		}
		res := r.s.Run(r.ctx, Step{Argv: []string{"zypper", "--non-interactive", "refresh"}, Env: []string{"ZYPP_LOCK_TIMEOUT=300"}, Network: true})
		if res.Err != nil || res.Exit != 0 {
			return failReason(res, "refresh_failed"), stepDetail("zypper refresh", res)
		}
	}
	if r.a.Freshness != nil {
		for _, x := range r.a.Freshness() {
			if r.mgr == "dnf" {
				r.disabled = append(r.disabled, x.ID)
			}
			r.refused = append(r.refused, map[string]any{"id": x.ID, "reason": x.Reason})
		}
		if len(r.refused) > 0 && r.mgr != "dnf" { // apt and zypper can't leave one source out: the task fails
			return "repo_stale", fmt.Sprintf("repositories refused for package tasks (7.4): %v", r.refused)
		}
	}
	return "", ""
}

func failReason(res StepResult, def string) string {
	if locked(res.Stdout + res.Stderr) {
		return "package_manager_locked"
	}
	return def
}

func stepDetail(what string, res StepResult) string {
	if res.Err != nil {
		return what + ": " + res.Err.Error()
	}
	e := strings.TrimSpace(res.Stderr)
	if len(e) > 4000 {
		e = e[len(e)-4000:]
	}
	return fmt.Sprintf("%s: exit %d: %s", what, res.Exit, e)
}

// retry runs a dnf step, retrying 5 × 60 s while the package manager is locked (8.4).
func (r *run) retry(s Step) StepResult {
	var res StepResult
	for i := 0; i < 6; i++ {
		res = r.s.Run(r.ctx, s)
		if res.Err != nil || res.Exit == 0 || res.Exit == 100 || !locked(res.Stdout+res.Stderr) || i == 5 {
			return res
		}
		if r.a.Sleep != nil {
			r.a.Sleep(time.Minute)
		} else {
			time.Sleep(time.Minute)
		}
	}
	return res
}

var aptInst = regexp.MustCompile(`^Inst (\S+) (?:\[(\S+)\] )?\((\S+) (.*?)(?: \[(\S+)\])?\)`)

// list returns the available updates (8.4: apt simulates a dist-upgrade; dnf check-update and updateinfo; zypper
// list-updates and list-patches --category security).
func (r *run) list() ([]Update, string, string) {
	var ups []Update
	switch r.mgr {
	case "apt":
		res := r.s.Run(r.ctx, Step{Argv: []string{"apt-get", "-s", "-o", "Debug::NoLocking=1", "dist-upgrade"}, Env: r.aptEnv()})
		if res.Err != nil || res.Exit != 0 {
			return nil, failReason(res, "list_failed"), stepDetail("apt-get -s dist-upgrade", res)
		}
		for _, line := range strings.Split(res.Stdout, "\n") {
			m := aptInst.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			ups = append(ups, Update{Name: m[1], From: m[2], To: m[3], Arch: m[5], Security: strings.Contains(m[4], "-security")})
		}
		r.secKnown = true
	case "dnf":
		args := append([]string{"dnf", "-q", "-C"}, r.dnfRepoArgs()...)
		res := r.s.Run(r.ctx, Step{Argv: append(args, "check-update")})
		if res.Err != nil || (res.Exit != 0 && res.Exit != 100) {
			return nil, failReason(res, "list_failed"), stepDetail("dnf check-update", res)
		}
		inst := r.rpmVersions()
		for _, line := range strings.Split(res.Stdout, "\n") {
			if strings.HasPrefix(line, "Obsoleting") {
				break
			}
			f := strings.Fields(line)
			if len(f) != 3 || !strings.Contains(f[0], ".") {
				continue
			}
			name, arch := f[0], ""
			if i := strings.LastIndex(name, "."); i > 0 {
				name, arch = name[:i], name[i+1:]
			}
			ups = append(ups, Update{Name: name, Arch: arch, To: f[1], From: inst[name+"."+arch]})
		}
		sec := r.s.Run(r.ctx, Step{Argv: append(append([]string{}, args...), "updateinfo", "list", "--security")})
		if sec.Err == nil && sec.Exit == 0 {
			r.secKnown = true
			names := map[string]bool{}
			for _, line := range strings.Split(sec.Stdout, "\n") {
				f := strings.Fields(line)
				if len(f) >= 3 {
					names[rpmName(f[len(f)-1])] = true
				}
			}
			for i := range ups {
				ups[i].Security = names[ups[i].Name]
			}
		}
	case "zypper":
		res := r.s.Run(r.ctx, Step{Argv: []string{"zypper", "--non-interactive", "--no-refresh", "--xmlout", "list-updates"}, Env: []string{"ZYPP_LOCK_TIMEOUT=300"}})
		if res.Err != nil || res.Exit != 0 {
			return nil, failReason(res, "list_failed"), stepDetail("zypper list-updates", res)
		}
		for _, m := range zypUpdate.FindAllStringSubmatch(res.Stdout, -1) {
			attrs := xmlAttrs(m[1])
			if attrs["kind"] != "" && attrs["kind"] != "package" {
				continue
			}
			ups = append(ups, Update{Name: attrs["name"], Arch: attrs["arch"], To: attrs["edition"], From: attrs["edition-old"]})
		}
	}
	sort.Slice(ups, func(i, j int) bool { return ups[i].Name+ups[i].Arch < ups[j].Name+ups[j].Arch })
	var clean []Update
	for _, u := range ups {
		if validName.MatchString(u.Name) && validVersion.MatchString(u.To) && (u.From == "" || validVersion.MatchString(u.From)) {
			clean = append(clean, u)
		}
	}
	return clean, "", ""
}

var (
	validName    = regexp.MustCompile(`^[a-z0-9][a-z0-9+._:-]{0,127}$`)
	validVersion = regexp.MustCompile(`^[A-Za-z0-9+._:~^-]{1,100}$`)
	zypUpdate    = regexp.MustCompile(`<update\s([^>]*)>`)
	xmlAttr      = regexp.MustCompile(`([a-z-]+)="([^"]*)"`)
	rpmNEVRA     = regexp.MustCompile(`^(.+)-[^-]+-[^-]+$`)
)

func xmlAttrs(s string) map[string]string {
	out := map[string]string{}
	for _, m := range xmlAttr.FindAllStringSubmatch(s, -1) {
		out[m[1]] = m[2]
	}
	return out
}

// rpmName is the name of a NEVRA (openssl-libs-1:3.2.2-6.el9.x86_64 → openssl-libs).
func rpmName(nevra string) string {
	if i := strings.LastIndex(nevra, "."); i > 0 {
		nevra = nevra[:i]
	}
	if m := rpmNEVRA.FindStringSubmatch(nevra); m != nil {
		return m[1]
	}
	return nevra
}

// rpmVersions maps name.arch to [epoch:]version-release.
func (r *run) rpmVersions() map[string]string {
	res := r.s.Run(r.ctx, Step{Argv: []string{"rpm", "-qa", "--qf", `%{NAME}.%{ARCH} %{EPOCHNUM}:%{VERSION}-%{RELEASE}\n`}})
	out := map[string]string{}
	for _, line := range strings.Split(res.Stdout, "\n") {
		f := strings.Fields(line)
		if len(f) == 2 {
			out[f[0]] = strings.TrimPrefix(f[1], "0:")
		}
	}
	return out
}

// installed maps package (name, or name.arch for rpm) to its installed version.
func (r *run) installed() map[string]string {
	if r.mgr == "apt" {
		res := r.s.Run(r.ctx, Step{Argv: []string{"dpkg-query", "-W", "-f=${Package} ${Version}\n"}})
		out := map[string]string{}
		for _, line := range strings.Split(res.Stdout, "\n") {
			if f := strings.Fields(line); len(f) == 2 {
				out[f[0]] = f[1]
			}
		}
		return out
	}
	return r.rpmVersions()
}

func key(mgr string, u Update) string {
	if mgr == "apt" || u.Arch == "" {
		return u.Name
	}
	return u.Name + "." + u.Arch
}

func (r *run) upgrade(req actions.Request, base map[string]any, out actions.Outcome, fail func(string, string) actions.Outcome) actions.Outcome {
	scope := base["scope"].(string)
	var wanted []string
	if l, ok := req.Params["packages"].([]any); ok {
		for _, x := range l {
			if s, ok := x.(string); ok {
				wanted = append(wanted, s)
			}
		}
	}
	if scope == "packages" && len(wanted) == 0 {
		return fail("upgrade_failed", "scope packages needs the packages parameter")
	}
	// Interrupted package state first (8.4).
	if r.mgr == "apt" {
		audit := r.s.Run(r.ctx, Step{Argv: []string{"dpkg", "--audit"}})
		if strings.TrimSpace(audit.Stdout) != "" {
			a := base["audit"].(map[string]any)
			a["interrupted"] = true
			fix := r.s.Run(r.ctx, Step{Argv: []string{"dpkg", "--configure", "-a"}, Env: []string{"DEBIAN_FRONTEND=noninteractive"}})
			if fix.Err != nil || fix.Exit != 0 {
				return fail("dpkg_interrupted", stepDetail("dpkg --configure -a", fix))
			}
			a["repaired"] = true
		}
	}
	ups, reason, detail := r.list()
	if reason != "" {
		return fail(reason, detail)
	}
	var sel []Update
	for _, u := range ups {
		switch scope {
		case "all":
			sel = append(sel, u)
		case "security":
			if u.Security || !r.secKnown {
				sel = append(sel, u)
			}
		case "packages":
			for _, w := range wanted {
				if u.Name == w {
					sel = append(sel, u)
				}
			}
		}
	}
	before := r.installed()
	var res StepResult
	upgradeStep := ""
	if len(sel) > 0 || r.mgr == "zypper" && scope == "security" {
		var names []string
		for _, u := range sel {
			names = append(names, u.Name)
		}
		switch r.mgr {
		case "apt":
			args := []string{"apt-get", "-y", "-q", "-o", "DPkg::Lock::Timeout=300", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"}
			if scope == "all" {
				args = append(args, "upgrade", "--with-new-pkgs")
			} else {
				args = append(append(args, "install", "--only-upgrade"), names...)
			}
			upgradeStep = "apt-get upgrade"
			res = r.s.Run(r.ctx, Step{Argv: args, Env: r.aptEnv(), Network: true})
		case "dnf":
			args := append([]string{"dnf", "-y"}, r.dnfRepoArgs()...)
			switch scope {
			case "all":
				args = append(args, "upgrade")
			case "security":
				args = append(args, "upgrade-minimal", "--security")
			default:
				args = append(append(args, "upgrade"), names...)
			}
			upgradeStep = "dnf upgrade"
			res = r.retry(Step{Argv: args, Network: true})
		case "zypper":
			args := []string{"zypper", "--non-interactive", "--no-refresh"}
			switch scope {
			case "security":
				args = append(args, "patch", "--category", "security")
			case "all":
				args = append(args, "update")
			default:
				args = append(append(args, "update"), names...)
			}
			upgradeStep = "zypper " + args[3]
			res = r.s.Run(r.ctx, Step{Argv: args, Env: []string{"ZYPP_LOCK_TIMEOUT=300"}, Network: true})
			if res.Exit == 103 { // zypper updated itself: run again (8.4)
				res = r.s.Run(r.ctx, Step{Argv: args, Env: []string{"ZYPP_LOCK_TIMEOUT=300"}, Network: true})
			}
		}
	}
	after := r.installed()
	var inst, failed []any
	for k, v := range after {
		old, had := before[k]
		if had && old == v || !had && len(before) == 0 {
			continue
		}
		name := k
		if r.mgr != "apt" {
			if i := strings.LastIndex(k, "."); i > 0 {
				name = k[:i]
			}
		}
		if !validName.MatchString(name) || !validVersion.MatchString(v) || had && !validVersion.MatchString(old) {
			continue
		}
		e := map[string]any{"name": name, "to": v}
		if had {
			e["from"] = old
		}
		inst = append(inst, e)
	}
	for _, u := range sel {
		if v := after[key(r.mgr, u)]; v != before[key(r.mgr, u)] {
			continue
		}
		e := map[string]any{"name": u.Name, "to": u.To}
		if u.From != "" {
			e["from"] = u.From
		}
		failed = append(failed, e)
	}
	sort.Slice(inst, func(i, j int) bool {
		return inst[i].(map[string]any)["name"].(string) < inst[j].(map[string]any)["name"].(string)
	})
	okExit := res.Exit == 0 || r.mgr == "zypper" && res.Exit >= 100 && res.Exit <= 103
	reboot := r.rebootRequired(res)
	if upgradeStep != "" && (res.Err != nil || !okExit) && len(inst) == 0 {
		base["reboot_required"] = reboot
		return fail(failReason(res, "upgrade_failed"), stepDetail(upgradeStep, res))
	}
	var t1, t2 bool
	base["installed"], t1 = capList(inst, schema.PkgMaxUpgrade)
	base["failed"], t2 = capList(failed, schema.PkgMaxUpgrade)
	base["truncated"], base["reboot_required"] = t1 || t2, reboot
	base["learned_hosts"] = toAny(r.s.Learned())
	out.Structured, out.FinishedAt = base, r.a.now().Unix()
	if upgradeStep != "" && !okExit {
		out.Detail = stepDetail(upgradeStep, res)
	}
	return out
}

// rebootRequired is 8.6: apt /var/run/reboot-required, dnf needs-restarting -r (exit 1), zypper needs-rebooting
// (exit 102) or the upgrade's own 102.
func (r *run) rebootRequired(up StepResult) bool {
	switch r.mgr {
	case "apt":
		return r.a.Exists != nil && r.a.Exists("/var/run/reboot-required")
	case "dnf":
		res := r.s.Run(r.ctx, Step{Argv: []string{"needs-restarting", "-r"}})
		return res.Err == nil && res.Exit == 1
	case "zypper":
		if up.Exit == 102 {
			return true
		}
		res := r.s.Run(r.ctx, Step{Argv: []string{"zypper", "needs-rebooting"}})
		return res.Err == nil && res.Exit == 102
	}
	return false
}
