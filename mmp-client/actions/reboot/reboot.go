// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package reboot is the built-in system.reboot (LLD Client 8.8, Common 5.14; R143). Run asks the OS for a restart
// after the warning period and then waits: the executor is stopped by the shutdown, the journal row stays started,
// and the executor's startup recovery (5.5) finishes the job in the new boot with Finished. A boot ID that hasn't
// changed by the task's timeout is failed: not_rebooted (the scheduled restart is cancelled).
package reboot

import (
	"context"
	"fmt"
	"time"

	"mmp/client/actions"
	"mmp/common/payload"
)

// DefaultWarnS is SETTINGS.reboot.warn_s's default (8.8), used when no SETTINGS (or no reboot member) is held.
const DefaultWarnS = 300

// Rebooter is the OS side: a restart after warnS seconds with a message to logged-in users, and its cancellation.
type Rebooter interface {
	Reboot(warnS int64, message string) error
	Cancel() error
}

// Action is system.reboot.
type Action struct {
	OS       Rebooter
	Boot     func() payload.Boot
	Services func() []payload.ServiceActive // post_reboot_services; nil: none
	WarnS    int64                          // default DefaultWarnS
	// Settings is the held SETTINGS.reboot (slice 9a, N223): warn_s, required_services (checked after the restart)
	// and checkin_timeout_s (the not_rebooted deadline instead of the task's timeout_s). nil or nil result: defaults.
	Settings func() *payload.RebootSettings
	Poll     time.Duration // how often the wait looks at the boot ID; default 5 s
	Settle   time.Duration // after the reboot, how long Finished waits for the services; default 2 min
	Now      func() time.Time
}

// Declaration: no parameters, reboot always, no task network, a JSON result (Common 5.4.3; risk change, Common 7.2).
func (a *Action) Declaration() actions.Declaration {
	return actions.Declaration{Params: map[string]payload.ParamSpec{}, Reboot: "always", Network: "none", Format: "json"}
}

func (a *Action) now() time.Time {
	if a.Now == nil {
		return time.Now()
	}
	return a.Now()
}

// Run requests the restart and waits for it (the executor normally doesn't come back from this call).
func (a *Action) Run(ctx context.Context, req actions.Request) actions.Outcome {
	start := a.now()
	warn := a.WarnS
	deadline := start.Unix() + req.TimeoutS
	if rs := a.settings(); rs != nil {
		warn = rs.WarnS
		if rs.CheckinTimeoutS > 0 {
			deadline = start.Unix() + rs.CheckinTimeoutS
		}
	}
	if warn <= 0 {
		warn = DefaultWarnS
	}
	before := a.Boot()
	msg := fmt.Sprintf("MMP: this computer restarts in %d s (system.reboot, run %s)", warn, req.RunID)
	if err := a.OS.Reboot(warn, msg); err != nil {
		return actions.Outcome{Failed: true, Exit: 1, Detail: "refused_by_os: " + err.Error(), StartedAt: start.Unix(), FinishedAt: a.now().Unix(),
			Structured: failure(before, start.Unix(), "refused_by_os")}
	}
	return a.Wait(ctx, before, start.Unix(), deadline)
}

func (a *Action) settings() *payload.RebootSettings {
	if a.Settings == nil {
		return nil
	}
	return a.Settings()
}

// Wait waits for the boot to change until the deadline (Unix seconds). A changed boot ID within this process's life
// can't really happen (the shutdown stops the executor); ctx ending means the executor is stopping for the restart,
// and the zero Outcome it returns is never used (the job engine writes no RESULT when ctx ended).
func (a *Action) Wait(ctx context.Context, before payload.Boot, requestedAt, deadline int64) actions.Outcome {
	poll := a.Poll
	if poll <= 0 {
		poll = 5 * time.Second
	}
	for a.now().Unix() < deadline {
		select {
		case <-ctx.Done():
			return actions.Outcome{}
		case <-time.After(poll):
		}
		if a.Boot().ID != before.ID {
			return a.Finished(ctx, before, requestedAt)
		}
	}
	cancelErr := a.OS.Cancel()
	detail := fmt.Sprintf("not_rebooted: the boot ID %s didn't change by the task's timeout", before.ID)
	if cancelErr != nil {
		detail += "; cancelling the scheduled restart: " + cancelErr.Error()
	}
	return actions.Outcome{Failed: true, Exit: 1, Detail: detail, FinishedAt: a.now().Unix(), Structured: failure(before, requestedAt, "not_rebooted")}
}

// failure is the structured result of a failed reboot (Common 5.14, N224): boot_before, requested_at and the reason.
func failure(before payload.Boot, requestedAt int64, reason string) map[string]any {
	return map[string]any{"boot_before": map[string]any{"id": before.ID, "time": before.Time}, "requested_at": requestedAt, "reason": reason}
}

// Finished is the result in the new boot (startup recovery, 5.5, 8.8): boot_before from the journal, boot_after the
// current boot, requested_at, and the MMP services' states after waiting up to Settle for them to run.
func (a *Action) Finished(ctx context.Context, before payload.Boot, requestedAt int64) actions.Outcome {
	settle := a.Settle
	if settle <= 0 {
		settle = 2 * time.Minute
	}
	svcs := []payload.ServiceActive{}
	if a.Services != nil {
		end := a.now().Add(settle)
		for {
			svcs = a.Services()
			up := true
			for _, s := range svcs {
				up = up && s.Active
			}
			if up || !a.now().Before(end) || ctx.Err() != nil {
				break
			}
			time.Sleep(2 * time.Second)
		}
	}
	after := a.Boot()
	list := []any{}
	for _, s := range svcs {
		list = append(list, map[string]any{"name": s.Name, "active": s.Active})
	}
	return actions.Outcome{FinishedAt: a.now().Unix(), Stdout: fmt.Sprintf("rebooted: boot %s -> %s\n", before.ID, after.ID),
		Structured: map[string]any{"boot_before": map[string]any{"id": before.ID, "time": before.Time},
			"boot_after": map[string]any{"id": after.ID, "time": after.Time}, "requested_at": requestedAt, "post_reboot_services": list}}
}
