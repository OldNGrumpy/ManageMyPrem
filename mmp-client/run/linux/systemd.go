// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build linux

// Package linux runs script tasks as transient systemd units with the unprivileged profile of LLD Client 6.1
// (R161): DynamicUser, a StateDirectory workspace, files opened by PID 1, IPAddressDeny=any, AF_INET only, the
// hardening properties of the profile, RuntimeMaxSec and LimitFSIZE, and ExecStart through the sandbox-run effect
// check. Slice 1 starts units with systemd-run and observes them with systemctl instead of the D-Bus API of 6.1
// (StartTransientUnit, PropertiesChanged), so it needs no D-Bus library; the unit properties are the same. The
// restricted root profile and root runs are slice 3.
package linux

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"mmp/client/run"
	"mmp/common/payload"
)

const (
	tasksDir   = "/var/lib/mmp-tasks"         // 0711; holds systemd's symlink per unprivileged run
	privateDir = "/var/lib/private/mmp-tasks" // 0700; the run directories (R161)
	dynMin     = 61184                        // systemd's dynamic UID range
	dynMax     = 65519
	nobody     = 65534
)

// Systemd is the lab runner.
type Systemd struct {
	Executable string // path of mmp-executor for sandbox-run (default: os.Executable)
}

func unit(runID string) string { return "mmp-task-" + runID + ".service" }

// Available is the part of the isolation self-test (6.4) slice 1 has: systemd-run present, cgroup v2 and
// fs.protected_hardlinks = 1. slice 3: the probe units of 6.4 (IP filter, unix sockets, run separation).
func (s *Systemd) Available() (bool, []string) {
	var reasons []string
	if _, err := exec.LookPath("systemd-run"); err != nil {
		reasons = append(reasons, "run_separation")
	}
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		reasons = append(reasons, "cgroup_v2")
	}
	if b, err := os.ReadFile("/proc/sys/fs/protected_hardlinks"); err != nil || strings.TrimSpace(string(b)) != "1" {
		reasons = append(reasons, "hardlinks")
	}
	return len(reasons) == 0, reasons
}

func interpreter(name, script string) ([]string, error) {
	switch name {
	case "bash":
		return []string{"/bin/bash", "--noprofile", "--norc", script}, nil
	case "sh":
		return []string{"/bin/sh", script}, nil
	}
	return nil, fmt.Errorf("linux: interpreter %s", name)
}

// Start prepares /var/lib/private/mmp-tasks/<run_id> as root and starts the unit (6.1).
func (s *Systemd) Start(ctx context.Context, sp run.Spec) (string, error) {
	for _, d := range []struct {
		path string
		mode os.FileMode
	}{{tasksDir, 0o711}, {"/var/lib/private", 0o700}, {privateDir, 0o700}} {
		if err := os.MkdirAll(d.path, d.mode); err != nil {
			return "", err
		}
	}
	dir := filepath.Join(privateDir, sp.RunID)
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", err
	}
	files := map[string][]byte{"task.sh": []byte(sp.Body), "stdin.json": sp.Stdin, "stdout": nil, "stderr": nil, "result.json": nil}
	for name, b := range files {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			return "", err
		}
	}
	work := filepath.Join(tasksDir, sp.RunID) // the symlink systemd creates; the path the task sees
	cmd, err := interpreter(sp.Interpreter, filepath.Join(work, "task.sh"))
	if err != nil {
		return "", err
	}
	self := s.Executable
	if self == "" {
		if self, err = os.Executable(); err != nil {
			return "", err
		}
	}
	env := map[string]string{"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "TMPDIR": "/tmp", "HOME": work,
		"MMP_WORKDIR": work, "MMP_RESULT": filepath.Join(work, "result.json")}
	for k, v := range sp.Env {
		env[k] = v
	}
	props := []string{
		"Type=exec", "DynamicUser=yes",
		"StateDirectory=mmp-tasks/" + sp.RunID, "StateDirectoryMode=0700",
		"WorkingDirectory=" + work,
		"StandardInput=file:" + filepath.Join(dir, "stdin.json"),
		"StandardOutput=file:" + filepath.Join(dir, "stdout"),
		"StandardError=file:" + filepath.Join(dir, "stderr"),
		"RuntimeMaxSec=" + strconv.FormatInt(sp.TimeoutS, 10), "KillMode=control-group", "RemainAfterExit=yes",
		"PrivateTmp=yes", "MemoryMax=1G", "TasksMax=256", "CPUQuota=200%",
		"IPAddressDeny=any", "RestrictAddressFamilies=AF_INET",
		"NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=read-only", "PrivateDevices=yes",
		"CapabilityBoundingSet=", "ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectKernelLogs=yes",
		"ProtectControlGroups=yes", "RestrictSUIDSGID=yes", "LimitFSIZE=2M",
		"LimitCORE=0", // N152: SIGXFSZ at the 2 MiB limit (or any crash) leaves no core with the task's memory
	}
	args := []string{"--unit=" + unit(sp.RunID), "--quiet", "--no-ask-password"}
	for _, p := range props {
		args = append(args, "--property="+p)
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		args = append(args, "--setenv="+k+"="+env[k])
	}
	args = append(args, "--", self, "sandbox-run", "--profile", "unprivileged", "--")
	args = append(args, cmd...)
	if out, err := exec.CommandContext(ctx, "systemd-run", args...).CombinedOutput(); err != nil {
		os.RemoveAll(dir)
		return "", fmt.Errorf("systemd-run: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return unit(sp.RunID), nil
}

func show(runID string) (map[string]string, error) {
	out, err := exec.Command("systemctl", "show", unit(runID), "--property=LoadState,ActiveState,SubState,Result,ExecMainStatus,ExecMainCode,ExecMainStartTimestampMonotonic,ExecMainExitTimestampMonotonic").Output()
	if err != nil {
		return nil, err
	}
	m := map[string]string{}
	for _, l := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			m[k] = v
		}
	}
	return m, nil
}

func ended(m map[string]string) bool {
	return m["ActiveState"] == "failed" || m["ActiveState"] == "inactive" || m["ActiveState"] == "active" && m["SubState"] == "exited"
}

// Recover reports whether the unit of a run still exists and is running or has ended (5.5).
func (s *Systemd) Recover(runID string) (bool, bool) {
	m, err := show(runID)
	if err != nil || m["LoadState"] != "loaded" {
		return false, false
	}
	if ended(m) {
		return false, true
	}
	return true, false
}

// Wait polls the unit until it has ended, reads ExecMainStatus and Result (timeout → termination timeout, another
// failure without an exit → killed; R208), reads the output with the owner rule of 6.3 and cleans up.
func (s *Systemd) Wait(ctx context.Context, runID string, timeoutS int64) (run.Outcome, error) {
	var m map[string]string
	for {
		var err error
		if m, err = show(runID); err != nil {
			return run.Outcome{}, err
		}
		if ended(m) {
			break
		}
		select {
		case <-ctx.Done():
			return run.Outcome{}, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	out := run.Outcome{FinishedAt: time.Now().Unix()}
	code, _ := strconv.ParseInt(m["ExecMainStatus"], 10, 64)
	// RemainAfterExit keeps the unit (and ExecMainStatus) after the process exits. The lab (the slice-1-lab build notes,
	// N148) showed that on systemd 255 and 257 RuntimeMaxSec doesn't touch an exited unit later; the check that the
	// main process ran for the whole timeout_s stays as a guard for other versions.
	start, _ := strconv.ParseInt(m["ExecMainStartTimestampMonotonic"], 10, 64)
	exit, _ := strconv.ParseInt(m["ExecMainExitTimestampMonotonic"], 10, 64)
	ranFull := exit == 0 || exit-start >= timeoutS*1_000_000
	switch {
	case m["Result"] == "timeout" && ranFull:
		out.Termination = "timeout"
	case m["ExecMainCode"] == "1" || m["ExecMainCode"] == "exited": // CLD_EXITED
		out.ExitCode = &code
	default:
		out.Termination = "killed"
	}
	dir := filepath.Join(privateDir, runID)
	var err error
	out.Stdout, out.Stderr, out.Result, out.OutputErrors, err = run.ReadOutputs(dir, func(uid uint32) bool {
		return uid >= dynMin && uid <= dynMax || uid == nobody // 6.3, R161: systemd 257 chowns to nobody at stop
	})
	if err != nil { // the run directory itself failed the check: nothing is read
		out.OutputErrors = []payload.OutputError{{Stream: "stdout", Reason: "owner"}}
	}
	if out.ExitCode != nil && *out.ExitCode == 97 && strings.HasPrefix(string(out.Stderr), SandboxMarker) {
		out.Isolation, out.ExitCode = strings.TrimSpace(string(out.Stderr)), nil
	}
	exec.Command("systemctl", "stop", unit(runID)).Run()
	exec.Command("systemctl", "reset-failed", unit(runID)).Run()
	os.RemoveAll(dir) // RemoveAll doesn't follow symlinks inside the tree
	if fi, err := os.Lstat(filepath.Join(tasksDir, runID)); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		os.Remove(filepath.Join(tasksDir, runID))
	}
	return out, nil
}
