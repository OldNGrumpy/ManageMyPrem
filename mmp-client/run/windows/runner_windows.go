// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build windows

// Package winrun is the Windows task runner (LLD Client 6.2–6.4): an unprivileged run gets a new S4U batch logon of
// mmp-ro lowered to low integrity, its own directory readable only by that run's logon SID, and a Job Object with
// KILL_ON_JOB_CLOSE, a process and memory limit and no breakaway. The process starts suspended, joins the job, then
// resumes; stdout and stderr are pipes. The isolation self-test lives in selftest_windows.go.
package winrun

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"mmp/client/run"
	"mmp/client/run/winspec"
	"mmp/common/payload"
)

// Runner runs PowerShell script tasks.
type Runner struct {
	TasksDir   string // C:\ProgramData\MMP\executor\tasks (SYSTEM only)
	ROUser     string // mmp-ro
	ServerAddr string // host:port of the MMP server, for the firewall_executor reachability check (6.4)
	ProbeExe   string // mmp-executor.exe, run as the two dummy runs of the run_separation check
	Log        *log.Logger

	mu   sync.Mutex
	runs map[string]*proc

	st selfTestState
}

type proc struct {
	cmd      *exec.Cmd
	process  windows.Handle
	job      windows.Handle
	token    windows.Token
	dir      string
	owners   []string
	stdout   *winspec.Capture
	stderr   *winspec.Capture
	readers  sync.WaitGroup
	started  int64
	resultFn string
}

func (r *Runner) roSID() (string, error) {
	sid, _, _, err := windows.LookupSID("", r.ROUser)
	if err != nil {
		return "", fmt.Errorf("account %s: %w", r.ROUser, err)
	}
	return sid.String(), nil
}

func systemRoot() string {
	if s, err := windows.GetWindowsDirectory(); err == nil {
		return s
	}
	return `C:\Windows`
}

// systemPath is the system default PATH (Common 5.4.3): the machine Path value with %SystemRoot% expanded.
func systemPath(root string) string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`, registry.QUERY_VALUE)
	if err == nil {
		defer k.Close()
		if v, _, err := k.GetStringValue("Path"); err == nil && v != "" {
			return winspec.ExpandSystemRoot(v, root)
		}
	}
	return root + `\system32;` + root + `;` + root + `\System32\Wbem;` + root + `\System32\WindowsPowerShell\v1.0\`
}

// machineEnv is a machine environment variable (Session Manager\Environment), or def.
func machineEnv(name, def string) string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`, registry.QUERY_VALUE)
	if err != nil {
		return def
	}
	defer k.Close()
	if v, _, err := k.GetStringValue(name); err == nil && v != "" {
		return v
	}
	return def
}

// prepare creates an unprivileged run: token, directory with the 6.2 descriptor and a tmp subdirectory, and an empty
// result.json owned by mmp-ro. The caller sets p.cmd (command, environment, SysProcAttr from p.sysProcAttr()).
func (r *Runner) prepare(runID string) (*proc, error) {
	ro, err := r.roSID()
	if err != nil {
		return nil, err
	}
	tok, logon, err := RunToken(r.ROUser)
	if err != nil {
		return nil, err
	}
	p := &proc{token: tok, owners: []string{ro, logon}, stdout: &winspec.Capture{Half: run.MaxRead / 2},
		stderr: &winspec.Capture{Half: run.MaxRead / 2}}
	fail := func(err error) (*proc, error) {
		tok.Close()
		if p.dir != "" {
			removeTree(p.dir)
		}
		return nil, err
	}
	dir := filepath.Join(r.TasksDir, runID)
	if err := os.Mkdir(dir, 0o700); err != nil {
		return fail(err)
	}
	p.dir = dir
	if err := setSD(p.dir, winspec.RunDirSDDL(logon)); err != nil {
		return fail(fmt.Errorf("run directory descriptor: %w", err))
	}
	if err := os.Mkdir(filepath.Join(p.dir, "tmp"), 0o700); err != nil {
		return fail(err)
	}
	p.resultFn = filepath.Join(p.dir, "result.json")
	if err := os.WriteFile(p.resultFn, nil, 0o600); err != nil {
		return fail(err)
	}
	if err := setOwner(p.resultFn, ro); err != nil {
		return fail(fmt.Errorf("result.json owner: %w", err))
	}
	return p, nil
}

// sysProcAttr starts the process with the run token, suspended and without a window (6.2 step 3).
func (p *proc) sysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Token: syscall.Token(p.token), HideWindow: true,
		CreationFlags: windows.CREATE_SUSPENDED | windows.CREATE_NO_WINDOW}
}

// launch starts the prepared command suspended, puts it in a new Job Object and resumes it.
func (p *proc) launch() error {
	outR, outW, err := os.Pipe()
	if err != nil {
		return err
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		outR.Close()
		outW.Close()
		return err
	}
	p.cmd.Stdout, p.cmd.Stderr = outW, errW
	err = p.cmd.Start()
	outW.Close()
	errW.Close()
	if err != nil {
		outR.Close()
		errR.Close()
		return err
	}
	pid := uint32(p.cmd.Process.Pid)
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE|windows.PROCESS_SUSPEND_RESUME|
		windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		p.cmd.Process.Kill()
		outR.Close()
		errR.Close()
		return fmt.Errorf("OpenProcess: %w", err)
	}
	p.process = h
	if p.job, err = newJob(); err == nil {
		err = windows.AssignProcessToJobObject(p.job, h)
	}
	if err == nil {
		err = resumeProcess(h)
	}
	if err != nil {
		windows.TerminateProcess(h, 1)
		outR.Close()
		errR.Close()
		return fmt.Errorf("job object: %w", err)
	}
	p.started = time.Now().Unix()
	p.readers.Add(2)
	go func() { defer p.readers.Done(); copyTo(p.stdout, outR) }()
	go func() { defer p.readers.Done(); copyTo(p.stderr, errR) }()
	return nil
}

func copyTo(c *winspec.Capture, f *os.File) {
	defer f.Close()
	buf := make([]byte, 64<<10)
	for {
		n, err := f.Read(buf)
		if n > 0 {
			c.Write(buf[:n])
		}
		if err != nil {
			return
		}
	}
}

// wait waits for the process, killing the job at the timeout (termination "timeout"); then the job is terminated
// anyway, so no descendant outlives the run and the pipes close.
func (p *proc) wait(ctx context.Context, timeoutS int64) (exit uint32, termination string, err error) {
	deadline := time.Unix(p.started+timeoutS, 0)
	for {
		ms := uint32(1000)
		if d := time.Until(deadline); d < time.Second {
			ms = uint32(max(d, 0) / time.Millisecond)
		}
		ev, _ := windows.WaitForSingleObject(p.process, ms)
		if ev == windows.WAIT_OBJECT_0 {
			break
		}
		if ctx.Err() != nil {
			return 0, "", ctx.Err() // executor stopping: the job dies with our handle (KILL_ON_JOB_CLOSE)
		}
		if !time.Now().Before(deadline) {
			windows.TerminateJobObject(p.job, 1)
			termination = "timeout"
			windows.WaitForSingleObject(p.process, windows.INFINITE)
			break
		}
	}
	windows.GetExitCodeProcess(p.process, &exit)
	windows.TerminateJobObject(p.job, 1)
	p.cmd.Wait()
	done := make(chan struct{})
	go func() { p.readers.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
	}
	if termination == "" && exit >= 0xC0000000 {
		termination = "killed" // an NTSTATUS error code: crashed or terminated (6.2 step 6)
	}
	return exit, termination, nil
}

func (p *proc) close() {
	if p.job != 0 {
		windows.CloseHandle(p.job)
	}
	if p.process != 0 {
		windows.CloseHandle(p.process)
	}
	p.token.Close()
}

// Start prepares and starts a run (run.Runner).
func (r *Runner) Start(ctx context.Context, s run.Spec) (string, error) {
	if s.Interpreter != "powershell" {
		return "", fmt.Errorf("winrun: interpreter %s not on Windows", s.Interpreter)
	}
	root := systemRoot()
	p, err := r.prepare(s.RunID)
	if err != nil {
		return "", err
	}
	script := filepath.Join(p.dir, "script.ps1")
	if err := os.WriteFile(script, winspec.Script(s.Body), 0o600); err != nil {
		removeTree(p.dir)
		p.close()
		return "", err
	}
	p.cmd = exec.Command(winspec.PowerShellPath(root), append(append([]string{}, winspec.PowerShellArgs...), script)...)
	p.cmd.Dir = p.dir
	p.cmd.Env = winspec.Env(s.Env, root, systemPath(root), machineEnv("PATHEXT", winspec.DefaultPathExt), p.dir,
		filepath.Join(p.dir, "tmp"), p.resultFn)
	p.cmd.SysProcAttr = p.sysProcAttr()
	p.cmd.Stdin = bytes.NewReader(s.Stdin)
	if err := p.launch(); err != nil {
		removeTree(p.dir)
		p.close()
		return "", err
	}
	r.mu.Lock()
	if r.runs == nil {
		r.runs = map[string]*proc{}
	}
	r.runs[s.RunID] = p
	r.mu.Unlock()
	return fmt.Sprintf("pid %d", p.cmd.Process.Pid), nil
}

// Wait ends the run and reads its output (run.Runner).
func (r *Runner) Wait(ctx context.Context, runID string, timeoutS int64) (run.Outcome, error) {
	r.mu.Lock()
	p := r.runs[runID]
	r.mu.Unlock()
	if p == nil {
		return run.Outcome{}, fmt.Errorf("winrun: unknown run %s", runID)
	}
	exit, term, err := p.wait(ctx, timeoutS)
	if err != nil {
		return run.Outcome{}, err
	}
	out := run.Outcome{StartedAt: p.started, FinishedAt: time.Now().Unix(), Termination: term,
		Stdout: p.stdout.Bytes(), Stderr: p.stderr.Bytes()}
	code := int64(exit)
	out.ExitCode = &code
	res, reason := readResult(p.resultFn, p.owners, run.MaxResult+1+winspec.ResultReadExtra)
	if reason != "" {
		out.OutputErrors = append(out.OutputErrors, payload.OutputError{Stream: "result", Reason: reason})
	}
	out.Result = winspec.StripResultBOM(res) // N176: one leading UTF-8 BOM from Windows PowerShell 5.1
	p.close()
	if err := removeTree(p.dir); err != nil && r.Log != nil {
		r.Log.Printf("winrun: remove %s: %v", p.dir, err)
	}
	r.mu.Lock()
	delete(r.runs, runID)
	r.mu.Unlock()
	return out, nil
}

// Recover: a run of an earlier executor process can't still be running, since its Job Object died with that
// process (KILL_ON_JOB_CLOSE), so it is interrupted (5.5); its directory is removed.
func (r *Runner) Recover(runID string) (bool, bool) {
	removeTree(filepath.Join(r.TasksDir, runID))
	return false, false
}
