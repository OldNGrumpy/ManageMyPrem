// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows

package executor

import (
	"context"
	"errors"
	"io"
	"log"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"mmp/client/actions/reboot"
	"mmp/client/executor/jobs"
	"mmp/client/run/stub"
	"mmp/common/payload"
)

// fakeOS records the restart request; refuse makes the OS refuse it.
type fakeOS struct {
	mu        sync.Mutex
	requested chan int64
	cancelled bool
	refuse    error
}

func (f *fakeOS) Reboot(warnS int64, _ string) error {
	if f.refuse != nil {
		return f.refuse
	}
	f.requested <- warnS
	return nil
}

func (f *fakeOS) Cancel() error { f.mu.Lock(); f.cancelled = true; f.mu.Unlock(); return nil }

func rebootTask() payload.Task {
	return payload.Task{TaskID: "lab.reboot", Version: "1.0.0", Name: "reboot", OS: []payload.TaskOS{{Family: "ubuntu", MinVersion: "1"}},
		Kind: "builtin", Action: "system.reboot", Risk: "change", Reboot: "always", Network: "none", TimeoutS: 3,
		Output: payload.TaskOutput{Format: "json"}, Params: map[string]payload.ParamSpec{}}
}

func withReboot(x *Executor, os *fakeOS, boot func() payload.Boot) {
	x.Boot = boot
	x.Jobs.Actions = map[string]jobs.Action{"system.reboot": &reboot.Action{OS: os, Boot: boot, Poll: 100 * time.Millisecond,
		Services: func() []payload.ServiceActive { return []payload.ServiceActive{{Name: "mmp-agent", Active: true}} }}}
}

// TestRebootAcrossBoots: system.reboot asks the OS for the restart and the executor stops with the job started; in
// the new boot startup recovery signs the finished RESULT with boot_before (the journal's), boot_after (the new
// boot) and RESULT.boot = boot_after, started_boot = boot_before (LLD Client 5.5, 8.8, Common 5.14, R143, R153).
func TestRebootAcrossBoots(t *testing.T) {
	r := newRig(t)
	b1 := payload.Boot{ID: "boot-1", Time: time.Now().Unix() - 3600}
	os1 := &fakeOS{requested: make(chan int64, 1)}
	withReboot(r.x, os1, func() payload.Boot { return b1 })
	d := r.catalog(1, rebootTask())[0]
	env, j := r.job(d, nil)
	if resp := r.submit(env); resp.State != "queued" {
		t.Fatalf("submit: %+v", resp)
	}
	select {
	case w := <-os1.requested:
		if w != reboot.DefaultWarnS {
			t.Fatalf("warn %d", w)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no restart requested")
	}
	r.cancel() // the shutdown stops the executor
	time.Sleep(300 * time.Millisecond)
	r.x.Store.Close()

	b2 := payload.Boot{ID: "boot-2", Time: time.Now().Unix()}
	x2, err := New(filepath.Join(r.dir, "state"), filepath.Join(r.dir, "executor.key"), r.tf, &stub.Runner{Dir: filepath.Join(r.dir, "runs")}, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	defer x2.Store.Close()
	x2.NoCollectors = true
	withReboot(x2, &fakeOS{requested: make(chan int64, 1)}, func() payload.Boot { return b2 })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := x2.Start(ctx); err != nil {
		t.Fatal(err)
	}
	r2 := *r
	r2.x, r2.ctx = x2, ctx
	res := r2.results(j.JobID, "finished")
	f := res[len(res)-1]
	st, _ := f.Structured.(map[string]any)
	bb, _ := st["boot_before"].(map[string]any)
	ba, _ := st["boot_after"].(map[string]any)
	if f.Boot.ID != "boot-2" || f.StartedBoot == nil || f.StartedBoot.ID != "boot-1" || bb["id"] != "boot-1" || ba["id"] != "boot-2" ||
		f.RebootRequired == nil || *f.RebootRequired || st["requested_at"] == nil {
		t.Fatalf("finished RESULT: %+v", f)
	}
}

// reason is structured.reason of a RESULT (N224).
func reason(st any) string {
	m, _ := st.(map[string]any)
	r, _ := m["reason"].(string)
	return r
}

// TestRebootFailures: the OS refuses the restart → failed, reason refused_by_os; no new boot by the timeout →
// failed not_rebooted and the scheduled restart cancelled; an executor restart in the same boot keeps waiting.
func TestRebootFailures(t *testing.T) {
	r := newRig(t)
	b1 := payload.Boot{ID: "boot-1", Time: 1}
	refused := &fakeOS{refuse: errors.New("permission denied")}
	withReboot(r.x, refused, func() payload.Boot { return b1 })
	d := r.catalog(1, rebootTask())[0]
	env, j := r.job(d, nil)
	r.submit(env)
	res := r.results(j.JobID, "failed")
	if f := res[len(res)-1]; reason(f.Structured) != "refused_by_os" || !strings.Contains(f.Stderr, "refused_by_os") {
		t.Fatalf("refused: %+v", f)
	}
	os2 := &fakeOS{requested: make(chan int64, 1)}
	withReboot(r.x, os2, func() payload.Boot { return b1 })
	env, j = r.job(d, nil)
	r.submit(env)
	res = r.results(j.JobID, "failed")
	f := res[len(res)-1]
	os2.mu.Lock()
	defer os2.mu.Unlock()
	if !os2.cancelled || reason(f.Structured) != "not_rebooted" || !strings.Contains(f.Stderr, "not_rebooted") {
		t.Fatalf("not rebooted: cancelled %v, %+v", os2.cancelled, f)
	}
}

// TestRebootExecutorRestart: the executor restarts in the same boot while the restart is pending: recovery waits
// again and, with no new boot by the timeout, the job fails not_rebooted (never re-run, never interrupted early).
func TestRebootExecutorRestart(t *testing.T) {
	r := newRig(t)
	b1 := payload.Boot{ID: "boot-1", Time: 1}
	os1 := &fakeOS{requested: make(chan int64, 1)}
	withReboot(r.x, os1, func() payload.Boot { return b1 })
	d := r.catalog(1, rebootTask())[0]
	env, j := r.job(d, nil)
	r.submit(env)
	<-os1.requested
	r.cancel()
	time.Sleep(300 * time.Millisecond)
	r.x.Store.Close()
	x2, err := New(filepath.Join(r.dir, "state"), filepath.Join(r.dir, "executor.key"), r.tf, &stub.Runner{Dir: filepath.Join(r.dir, "runs")}, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	defer x2.Store.Close()
	x2.NoCollectors = true
	os2 := &fakeOS{requested: make(chan int64, 1)}
	withReboot(x2, os2, func() payload.Boot { return b1 })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := x2.Start(ctx); err != nil {
		t.Fatal(err)
	}
	r2 := *r
	r2.x, r2.ctx = x2, ctx
	res := r2.results(j.JobID, "failed")
	f := res[len(res)-1]
	os2.mu.Lock()
	defer os2.mu.Unlock()
	if len(os2.requested) != 0 || !os2.cancelled || reason(f.Structured) != "not_rebooted" {
		t.Fatalf("same boot after a restart: %+v", f)
	}
}
