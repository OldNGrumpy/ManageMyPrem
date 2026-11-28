// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build windows

package winrun

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"mmp/client/run/winspec"
	"mmp/common/ids"
)

// The Windows isolation_reasons of LLD Client 6.4 (Common 5.13).
const (
	ReasonFirewallExecutor = "firewall_executor"
	ReasonFirewallRO       = "firewall_mmp_ro"
	ReasonS4U              = "s4u_logon"
	ReasonRunSeparation    = "run_separation"
	ReasonPipeOwner        = "pipe_owner"
)

const firewallRulesKey = `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`

type selfTestState struct {
	mu        sync.Mutex
	done      bool
	reasons   []string
	details   map[string]string
	pipeKnown bool
	pipeOK    bool
}

// SetPipeOwner records whether the IPC pipe was created with the executor's service SID as owner (pipe_owner).
func (r *Runner) SetPipeOwner(ok bool) {
	r.st.mu.Lock()
	r.st.pipeKnown, r.st.pipeOK = true, ok
	r.st.mu.Unlock()
}

// Available is the cached self-test (run.Runner). Before the first run, and while the pipe isn't created yet,
// nothing runs: every failing check is reported.
func (r *Runner) Available() (bool, []string) {
	r.st.mu.Lock()
	defer r.st.mu.Unlock()
	var out []string
	if !r.st.done {
		out = []string{ReasonFirewallExecutor, ReasonFirewallRO, ReasonS4U, ReasonRunSeparation}
	} else {
		out = append(out, r.st.reasons...)
	}
	if !r.st.pipeKnown || !r.st.pipeOK {
		out = append(out, ReasonPipeOwner)
	}
	return len(out) == 0, out
}

// Details is the last self-test's failure detail per reason, for the log and mmpctl.
func (r *Runner) Details() map[string]string {
	r.st.mu.Lock()
	defer r.st.mu.Unlock()
	out := map[string]string{}
	for k, v := range r.st.details {
		out[k] = v
	}
	return out
}

// RunSelfTest runs every check of 6.4 now and caches the result.
func (r *Runner) RunSelfTest(ctx context.Context) []string {
	details := map[string]string{}
	fail := func(reason, f string, a ...any) {
		if _, ok := details[reason]; !ok {
			details[reason] = fmt.Sprintf(f, a...)
		}
	}
	ro, roErr := r.roSID()
	rules, err := firewallRules()
	if err != nil {
		fail(ReasonFirewallExecutor, "read firewall rules: %v", err)
		fail(ReasonFirewallRO, "read firewall rules: %v", err)
	} else {
		if !rules[winspec.RuleExecutorOut].BlocksService("Out", "MMPExecutor") {
			fail(ReasonFirewallExecutor, "rule %s missing, disabled or not a full outbound block for MMPExecutor", winspec.RuleExecutorOut)
		}
		if !rules[winspec.RuleExecutorIn].BlocksService("In", "MMPExecutor") {
			fail(ReasonFirewallExecutor, "rule %s missing, disabled or not a full inbound block for MMPExecutor", winspec.RuleExecutorIn)
		}
		if roErr != nil {
			fail(ReasonFirewallRO, "%v", roErr)
		} else if !rules[winspec.RuleROOut].BlocksUser(ro) {
			fail(ReasonFirewallRO, "rule %s missing, disabled or not scoped to %s", winspec.RuleROOut, ro)
		}
	}
	// The executor must not reach the real server address (loopback isn't filtered, W1).
	if r.ServerAddr == "" {
		fail(ReasonFirewallExecutor, "no server address to test against")
	} else if c, err := net.DialTimeout("tcp", r.ServerAddr, 3*time.Second); err == nil {
		c.Close()
		fail(ReasonFirewallExecutor, "the executor reached %s", r.ServerAddr)
	}
	if t, logon, err := RunToken(r.ROUser); err != nil {
		fail(ReasonS4U, "%v", err)
	} else {
		if il, err := Integrity(t); err != nil || il != lowIntegrity || logon == "" {
			fail(ReasonS4U, "integrity %s (%v), logon SID %q", il, err, logon)
		}
		t.Close()
	}
	if _, bad := details[ReasonS4U]; bad {
		fail(ReasonRunSeparation, "no run token (s4u_logon)")
	} else if err := r.separationProbe(ctx); err != nil {
		fail(ReasonRunSeparation, "%v", err)
	}
	var reasons []string
	for _, k := range []string{ReasonFirewallExecutor, ReasonFirewallRO, ReasonS4U, ReasonRunSeparation} {
		if _, bad := details[k]; bad {
			reasons = append(reasons, k)
		}
	}
	r.st.mu.Lock()
	r.st.done, r.st.reasons, r.st.details = true, reasons, details
	r.st.mu.Unlock()
	if r.Log != nil {
		if len(reasons) == 0 {
			r.Log.Printf("self-test: all Windows isolation checks pass")
		} else {
			r.Log.Printf("self-test: failing %v: %v", reasons, details)
		}
	}
	return reasons
}

// SelfTestLoop runs the self-test at start and every hour (6.4).
func (r *Runner) SelfTestLoop(ctx context.Context) {
	r.RunSelfTest(ctx)
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			r.RunSelfTest(ctx)
		}
	}
}

func firewallRules() (map[string]winspec.FirewallRule, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, firewallRulesKey, registry.QUERY_VALUE)
	if err != nil {
		return nil, err
	}
	defer k.Close()
	out := map[string]winspec.FirewallRule{}
	for _, name := range []string{winspec.RuleExecutorOut, winspec.RuleExecutorIn, winspec.RuleROOut} {
		if v, _, err := k.GetStringValue(name); err == nil {
			out[name] = winspec.ParseFirewallRule(v)
		} else {
			out[name] = winspec.FirewallRule{}
		}
	}
	return out, nil
}

// ProbeResult is what run A of the separation probe reports.
type ProbeResult struct {
	Integrity string            `json:"integrity"`
	Allowed   map[string]string `json:"allowed"` // check → detail, only for checks that were NOT denied
}

// separationProbe is the run_separation check (6.4, R157): two dummy runs set up as in 6.2; run A tries to list run
// B's directory, read a file in it, and open B's process for PROCESS_VM_WRITE and for WRITE_DAC. All must be denied.
func (r *Runner) separationProbe(ctx context.Context) error {
	if r.ProbeExe == "" {
		return fmt.Errorf("no probe executable")
	}
	b, err := r.prepare("selftest-b-" + ids.NewUUIDv7())
	if err != nil {
		return fmt.Errorf("run B: %w", err)
	}
	defer func() { b.close(); removeTree(b.dir) }()
	os.WriteFile(b.dir+`\secret.txt`, []byte("run B data"), 0o600)
	b.cmd = exec.Command(r.ProbeExe, "selftest-probe", "victim")
	b.cmd.Dir, b.cmd.SysProcAttr = b.dir, b.sysProcAttr()
	if err := b.launch(); err != nil {
		return fmt.Errorf("start run B: %w", err)
	}
	a, err := r.prepare("selftest-a-" + ids.NewUUIDv7())
	if err != nil {
		windows.TerminateJobObject(b.job, 1)
		return fmt.Errorf("run A: %w", err)
	}
	defer func() { a.close(); removeTree(a.dir) }()
	a.cmd = exec.Command(r.ProbeExe, "selftest-probe", "attack", b.dir, strconv.Itoa(b.cmd.Process.Pid))
	a.cmd.Dir, a.cmd.SysProcAttr = a.dir, a.sysProcAttr()
	if err := a.launch(); err != nil {
		windows.TerminateJobObject(b.job, 1)
		return fmt.Errorf("start run A: %w", err)
	}
	_, term, err := a.wait(ctx, 30)
	windows.TerminateJobObject(b.job, 1)
	b.wait(ctx, 5)
	if err != nil || term != "" {
		return fmt.Errorf("run A didn't finish (%s %v)", term, err)
	}
	var res ProbeResult
	if err := json.Unmarshal(bytes.TrimSpace(a.stdout.Bytes()), &res); err != nil {
		return fmt.Errorf("run A output %q: %v", a.stdout.Bytes(), err)
	}
	if res.Integrity != lowIntegrity {
		return fmt.Errorf("run A integrity %s, want low", res.Integrity)
	}
	if len(res.Allowed) > 0 {
		return fmt.Errorf("run A was allowed: %v", res.Allowed)
	}
	return nil
}

// Probe is the selftest-probe subcommand of mmp-executor, run under a run token by separationProbe:
//
//	selftest-probe victim               sleeps up to 60 s (run B)
//	selftest-probe attack DIR PID       tries B's directory, file and process; prints a ProbeResult (run A)
func Probe(args []string) {
	if len(args) >= 1 && args[0] == "victim" {
		time.Sleep(60 * time.Second)
		return
	}
	if len(args) != 3 || args[0] != "attack" {
		os.Exit(2)
	}
	dir, pid := args[1], args[2]
	res := ProbeResult{Allowed: map[string]string{}}
	var t windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &t); err == nil {
		res.Integrity, _ = Integrity(t)
		t.Close()
	}
	if ents, err := os.ReadDir(dir); err == nil {
		res.Allowed["list_directory"] = fmt.Sprintf("%d entries", len(ents))
	}
	if b, err := os.ReadFile(dir + `\secret.txt`); err == nil {
		res.Allowed["read_file"] = fmt.Sprintf("%d bytes", len(b))
	}
	if err := os.WriteFile(dir+`\planted.txt`, []byte("x"), 0o600); err == nil {
		res.Allowed["write_file"] = "created"
	}
	n, _ := strconv.Atoi(pid)
	for name, access := range map[string]uint32{"process_vm_write": windows.PROCESS_VM_WRITE | windows.PROCESS_VM_OPERATION,
		"process_write_dac": windows.WRITE_DAC} {
		if h, err := windows.OpenProcess(access, false, uint32(n)); err == nil {
			windows.CloseHandle(h)
			res.Allowed[name] = "opened"
		}
	}
	json.NewEncoder(os.Stdout).Encode(res)
}
