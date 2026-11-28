// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows

// Package stub is a TEST-ONLY runner: it runs the script directly as the calling user, with the task's environment
// and files but WITHOUT ANY ISOLATION (no dynamic user, no IP filter, no read-only system). It exists for
// environments without systemd as PID 1, such as the cloud CI container. mmp-executor never selects it; only tests
// construct it. The lab uses run/linux.
package stub

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"mmp/client/run"
)

// Runner is the test-only runner.
type Runner struct {
	Dir         string // parent of the run directories
	Unavailable []string

	mu   sync.Mutex
	runs map[string]chan run.Outcome
}

func (r *Runner) Available() (bool, []string) { return len(r.Unavailable) == 0, r.Unavailable }

func (r *Runner) Recover(runID string) (bool, bool) { return false, false }

func (r *Runner) Start(ctx context.Context, sp run.Spec) (string, error) {
	dir := filepath.Join(r.Dir, sp.RunID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	for name, b := range map[string][]byte{"task.sh": []byte(sp.Body), "stdin.json": sp.Stdin, "stdout": nil, "stderr": nil, "result.json": nil} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			return "", err
		}
	}
	var argv []string
	switch sp.Interpreter {
	case "bash":
		argv = []string{"/bin/bash", "--noprofile", "--norc", filepath.Join(dir, "task.sh")}
	case "sh":
		argv = []string{"/bin/sh", filepath.Join(dir, "task.sh")}
	default:
		return "", errors.New("stub: interpreter")
	}
	env := []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8", "TMPDIR=" + dir, "HOME=" + dir, "MMP_WORKDIR=" + dir,
		"MMP_RESULT=" + filepath.Join(dir, "result.json")}
	for k, v := range sp.Env {
		env = append(env, k+"="+v)
	}
	stdin, _ := os.Open(filepath.Join(dir, "stdin.json"))
	stdout, _ := os.OpenFile(filepath.Join(dir, "stdout"), os.O_WRONLY, 0)
	stderr, _ := os.OpenFile(filepath.Join(dir, "stderr"), os.O_WRONLY, 0)
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Dir, cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = dir, env, stdin, stdout, stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return "", err
	}
	done := make(chan run.Outcome, 1)
	r.mu.Lock()
	if r.runs == nil {
		r.runs = map[string]chan run.Outcome{}
	}
	r.runs[sp.RunID] = done
	r.mu.Unlock()
	go func() {
		defer stdin.Close()
		defer stdout.Close()
		defer stderr.Close()
		exited := make(chan error, 1)
		go func() { exited <- cmd.Wait() }()
		var out run.Outcome
		select {
		case <-exited:
		case <-time.After(time.Duration(sp.TimeoutS) * time.Second):
			syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) // the whole process group, like KillMode=control-group
			<-exited
			out.Termination = "timeout"
		}
		ws := cmd.ProcessState.Sys().(syscall.WaitStatus)
		if out.Termination == "" {
			if ws.Exited() {
				c := int64(ws.ExitStatus())
				out.ExitCode = &c
			} else {
				out.Termination = "killed"
			}
		}
		out.FinishedAt = time.Now().Unix()
		uid := uint32(os.Getuid())
		var err error
		out.Stdout, out.Stderr, out.Result, out.OutputErrors, err = run.ReadOutputs(dir, func(u uint32) bool { return u == uid })
		if err != nil {
			out.Termination = "killed"
		}
		os.RemoveAll(dir)
		done <- out
	}()
	return "pid:" + filepath.Base(dir), nil
}

func (r *Runner) Wait(ctx context.Context, runID string, _ int64) (run.Outcome, error) {
	r.mu.Lock()
	done := r.runs[runID]
	r.mu.Unlock()
	if done == nil {
		return run.Outcome{}, errors.New("stub: unknown run")
	}
	select {
	case out := <-done:
		r.mu.Lock()
		delete(r.runs, runID)
		r.mu.Unlock()
		return out, nil
	case <-ctx.Done():
		return run.Outcome{}, ctx.Err()
	}
}
