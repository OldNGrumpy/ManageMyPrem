// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build windows

package wua

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os/exec"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"mmp/client/actions"
	"mmp/client/platform"
	winrun "mmp/client/run/windows"
	"mmp/common/payload"
)

const (
	keyPolicyWU = `SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate`
	keyMDM      = `SOFTWARE\Microsoft\PolicyManager\current\device\Update`
)

// Action is wua.scan or wua.install on Windows.
type Action struct {
	Name string        // wua.scan or wua.install
	Exe  string        // mmp-executor.exe (the helper is `mmp-executor wua-helper`)
	Mode func() string // SETTINGS.update_source: respect (default) or mmp
	Log  *log.Logger
}

// KBParam and AllSecurityParam are wua.install's parameters (LLD Client 8.5): a manifest repeats them exactly.
var (
	KBParam = payload.ParamSpec{Type: "string_list", Items: &payload.ItemsSpec{Type: "string", Pattern: strp("KB[0-9]{6,8}"), MaxLen: 10},
		MaxItems: func() *int64 { n := int64(100); return &n }()}
	AllSecurityParam = payload.ParamSpec{Type: "bool", Default: false}
)

// Declaration (Common 7.3, LLD Client 8.5): wua.scan has no parameters; wua.install takes kbs or all_security.
// Neither needs task network (WUA's own service fetches the updates); reboot never for the scan, may for the install.
func (a *Action) Declaration() actions.Declaration {
	if a.Name == "wua.install" {
		return actions.Declaration{Reboot: "may", Network: "none", Format: "json", Params: map[string]payload.ParamSpec{
			"kbs": KBParam, "all_security": AllSecurityParam}}
	}
	return actions.Declaration{Reboot: "never", Network: "none", Format: "json", Params: map[string]payload.ParamSpec{}}
}

func readValues(path string) (map[string]string, bool) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
	if err != nil {
		return nil, err == registry.ErrNotExist
	}
	defer k.Close()
	names, err := k.ReadValueNames(0)
	if err != nil {
		return nil, false
	}
	out := map[string]string{}
	for _, n := range names {
		if s, _, err := k.GetStringValue(n); err == nil {
			out[n] = s
		} else if i, _, err := k.GetIntegerValue(n); err == nil {
			out[n] = fmt.Sprint(i)
		}
	}
	return out, true
}

// snapshot reads the update-source policy once (8.1, 10.1).
func snapshot() Policy {
	gpo, ok1 := readValues(keyPolicyWU)
	au, _ := readValues(keyPolicyWU + `\AU`)
	mdm, _ := readValues(keyMDM)
	p := PolicyFrom(gpo, au, mdm)
	if p.Kind == "wsus" && !ok1 {
		p.ReadOK = false
	}
	return p
}

func heldBack() map[string]any {
	gpo, _ := readValues(keyPolicyWU)
	mdm, _ := readValues(keyMDM)
	upd, _ := readValues(`SOFTWARE\Microsoft\WindowsUpdate\UpdatePolicy\Settings`)
	ux, _ := readValues(`SOFTWARE\Microsoft\WindowsUpdate\UX\Settings`)
	return HeldBack(gpo, mdm, upd, ux)
}

// watcher re-reads the policy on every change notification of the policy keys (R239): RegNotifyChangeKeyValue on
// the parents, subtree, so keys created during the run count too.
type watcher struct {
	mu    sync.Mutex
	snaps []Policy
	stop  windows.Handle
	done  chan struct{}
}

func watch() *watcher {
	w := &watcher{snaps: []Policy{snapshot()}, done: make(chan struct{})}
	w.stop, _ = windows.CreateEvent(nil, 1, 0, nil)
	go func() {
		defer close(w.done)
		var keys []registry.Key
		var evs []windows.Handle
		for _, p := range []string{`SOFTWARE\Policies\Microsoft\Windows`, `SOFTWARE\Microsoft\PolicyManager\current\device`} {
			k, err := registry.OpenKey(registry.LOCAL_MACHINE, p, registry.NOTIFY)
			if err != nil {
				continue
			}
			ev, _ := windows.CreateEvent(nil, 0, 0, nil)
			keys, evs = append(keys, k), append(evs, ev)
		}
		defer func() {
			for i := range keys {
				keys[i].Close()
				windows.CloseHandle(evs[i])
			}
		}()
		arm := func(i int) {
			windows.RegNotifyChangeKeyValue(windows.Handle(keys[i]), true,
				windows.REG_NOTIFY_CHANGE_NAME|windows.REG_NOTIFY_CHANGE_LAST_SET, evs[i], true)
		}
		for i := range keys {
			arm(i)
		}
		handles := append([]windows.Handle{w.stop}, evs...)
		for {
			r, err := windows.WaitForMultipleObjects(handles, false, windows.INFINITE)
			if err != nil || r == windows.WAIT_OBJECT_0 {
				return
			}
			i := int(r - windows.WAIT_OBJECT_0 - 1)
			if i >= 0 && i < len(keys) {
				arm(i)
				p := snapshot()
				w.mu.Lock()
				w.snaps = append(w.snaps, p)
				w.mu.Unlock()
			}
		}
	}()
	return w
}

// end stops watching, takes the after-snapshot (R236) and returns every read of the run.
func (w *watcher) end() []Policy {
	windows.SetEvent(w.stop)
	<-w.done
	windows.CloseHandle(w.stop)
	w.mu.Lock()
	defer w.mu.Unlock()
	return append(w.snaps, snapshot())
}

// helperRun is one helper process: its selection report, scan, install, and how it ended.
type helperRun struct {
	sel    *Msg
	scan   *Msg
	inst   *Msg
	killed string // "" ran to the end; "selection" or "scan" timer; "deadline"
	err    string
}

func (a *Action) runHelper(ctx context.Context, req HelperReq, deadline time.Time) helperRun {
	var hr helperRun
	cmd := exec.Command(a.Exe, "wua-helper")
	in, _ := json.Marshal(req)
	cmd.Stdin = bytes.NewReader(in)
	out, err := cmd.StdoutPipe()
	if err != nil {
		hr.err = err.Error()
		return hr
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	job, proc, err := winrun.StartInJob(cmd)
	if err != nil {
		hr.err = "start helper: " + err.Error()
		return hr
	}
	defer windows.CloseHandle(proc)
	defer windows.CloseHandle(job)
	msgs := make(chan Msg, 8)
	go func() {
		defer close(msgs)
		s := bufio.NewScanner(out)
		s.Buffer(make([]byte, 64<<10), 64<<20)
		for s.Scan() {
			var m Msg
			if json.Unmarshal(s.Bytes(), &m) == nil {
				msgs <- m
			}
		}
	}()
	timer := time.NewTimer(SelectionTimeout) // R238: the selection timer starts with the helper
	defer timer.Stop()
	stage := "selection"
	dl := time.NewTimer(time.Until(deadline))
	defer dl.Stop()
	kill := func(why string) {
		hr.killed = why
		windows.TerminateJobObject(job, 1)
	}
loop:
	for {
		select {
		case m, ok := <-msgs:
			if !ok {
				break loop
			}
			switch m.Type {
			case "selection":
				hr.sel = &m
				stage = "scan"
				timer.Reset(ScanTimeout) // then the 15-minute scan watchdog
			case "scan":
				hr.scan = &m
				stage = "install"
				timer.Stop()
			case "install":
				hr.inst = &m
			case "error":
				hr.err = m.Error
			}
		case <-timer.C:
			if stage == "selection" || stage == "scan" {
				kill(stage)
				break loop
			}
		case <-dl.C:
			kill("deadline")
			break loop
		case <-ctx.Done():
			kill("deadline")
			break loop
		}
	}
	cmd.Wait()
	if hr.err == "" && stderr.Len() > 0 && hr.scan == nil {
		hr.err = strings.TrimSpace(stderr.String())
	}
	return hr
}

// Run is one wua.scan or wua.install (8.5).
func (a *Action) Run(ctx context.Context, r actions.Request) actions.Outcome {
	start := time.Now()
	out := actions.Outcome{StartedAt: start.Unix()}
	defer func() { out.FinishedAt = time.Now().Unix() }()
	deadline := start.Add(time.Duration(r.TimeoutS) * time.Second)
	mode := "respect"
	if a.Mode != nil && a.Mode() == "mmp" {
		mode = "mmp"
	}
	req := HelperReq{Op: "scan", Mode: mode, BootTime: platform.Boot().Time}
	if r.Action == "wua.install" {
		req.Op = "install"
		if kbs, ok := r.Params["kbs"].([]any); ok {
			for _, k := range kbs {
				if s, ok := k.(string); ok {
					req.KBs = append(req.KBs, s)
				}
			}
		}
		req.AllSecurity, _ = r.Params["all_security"].(bool)
	}
	held := heldBack()
	w := watch() // the before-snapshot is its first read
	var log strings.Builder
	var first *Msg
	var last helperRun
	for attempt := 0; ; attempt++ {
		last = a.runHelper(ctx, req, deadline)
		if first == nil && last.sel != nil {
			first = last.sel // the run's selection is the first report (R233, R235)
		}
		fmt.Fprintf(&log, "attempt %d: ", attempt+1)
		switch {
		case last.killed != "":
			fmt.Fprintf(&log, "helper killed by the %s timer\n", last.killed)
		case last.scan != nil && last.scan.HResult != "":
			fmt.Fprintf(&log, "scan failed %s %s\n", last.scan.HResult, last.scan.Error)
		case last.scan != nil:
			fmt.Fprintf(&log, "scan: %d updates\n", len(last.scan.Updates))
		default:
			fmt.Fprintf(&log, "helper ended without a scan: %s\n", last.err)
		}
		transient := last.killed == "" && last.scan != nil && Transient(last.scan.HResult)
		if !transient || attempt >= len(RetryDelays) || time.Now().Add(RetryDelays[attempt]).After(deadline) {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(RetryDelays[attempt]): // U23
		}
		if ctx.Err() != nil {
			break
		}
	}
	src := DecideSource(mode, first, w.end())
	out.Stdout = log.String()
	fail := func(reason string) {
		var v map[string]any
		var err error
		if r.Action == "wua.install" {
			v, err = FailedInstall(src, reason)
		} else {
			v, err = FailedScan(src, held, reason)
		}
		if err == nil {
			out.Structured = v
		}
		out.Failed, out.Exit = true, 1
	}
	switch {
	case last.killed == "deadline" && r.Action == "wua.install" && last.scan != nil && last.scan.HResult == "":
		// N187 (22 Nov): killed by the task timeout during the install. Windows finishes or fails the install
		// on its own; the RESULT is interrupted and reconciled from inventory (8.5 V12, R111, R138). Never re-run.
		out.Interrupted = true
		fmt.Fprintf(&log, "install interrupted by the task timeout; Windows finishes or fails it on its own\n")
		out.Stdout = log.String()
	case last.killed == "deadline":
		out.Termination, out.Exit = "timeout", 1 // the whole action's timeout before the install: no structured (Common 5.4.3)
	case last.killed != "":
		fail("timeout") // selection or scan watchdog (R238)
	case last.scan == nil:
		out.Failed, out.Exit, out.Detail = true, 1, last.err
	case last.scan.HResult != "" && Transient(last.scan.HResult):
		fail("update_server_unavailable") // U23, after the retries
	case last.scan.HResult != "":
		out.Failed, out.Exit, out.Detail = true, 1, "scan failed: "+last.scan.HResult+" "+last.scan.Error
	case r.Action == "wua.scan":
		v, err := ScanResult(src, held, last.scan.Updates)
		if err != nil {
			out.Failed, out.Exit, out.Detail = true, 1, err.Error()
		} else {
			out.Structured = v
		}
	case last.inst == nil:
		out.Failed, out.Exit, out.Detail = true, 1, "install: helper ended without a result: "+last.err
	default:
		rr, newly := RebootDecision(last.inst.RebootRequired, last.inst.PendingBefore, last.inst.PendingAfter) // 8.6, N193
		fmt.Fprintf(&log, "reboot pending before %v, after %v, newly set %v; installer says %v\n", last.inst.PendingBefore,
			last.inst.PendingAfter, newly, last.inst.RebootRequired)
		v, err := InstallResult(src, last.inst.Rows, rr)
		if err != nil {
			out.Failed, out.Exit, out.Detail = true, 1, err.Error()
		} else {
			out.Structured = v
			fmt.Fprintf(&log, "install: %s; reboot_required %v\n", CountsLine(v["counts"]), v["reboot_required"])
			if miss := NotOffered(req.KBs, last.inst.Rows); len(miss) > 0 { // backlog N189: not rows, only noted here
				fmt.Fprintf(&log, "not offered by the rescan, not selected: %s\n", strings.Join(miss, " "))
			}
			out.Stdout = log.String()
		}
	}
	if a.Log != nil {
		a.Log.Printf("%s run %s: %s", r.Action, r.RunID, strings.ReplaceAll(strings.TrimSpace(out.Stdout), "\n", "; "))
	}
	return out
}
