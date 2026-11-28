// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package jobs

import (
	"context"
	"errors"
	"fmt"
	"time"

	"mmp/common/authz"
	"mmp/common/baseline"
	"mmp/common/envelope"
	"mmp/common/payload"
	"mmp/common/refusal"
	"mmp/common/risk"
	"mmp/common/window"
	"mmp/server/internal/db"
	"mmp/server/internal/settings"
)

// Windows (N297, slice 12): the server refuses to approve a change/privileged job that can't start in a maintenance
// window of its device before not_after (E_NO_WINDOW), and plans a user's job so that it reaches the next window.
// The windows and the start margin are the ones the executor checks at start (Common 8 step 6a): those the device's
// latest SETTINGS selects, or all of its classes' windows before it has any (as the rollout engine plans, D25).

// WindowSpec is what a job's start depends on: whether windows apply to it at all, the windows, its start margin
// and the device's baseline limits.
type WindowSpec struct {
	Applies bool
	Windows [][]payload.Window
	Margin  int64
	Limits  baseline.Limits
}

// windowSpec builds the spec for a task of effective risk eff on the device of st. Windows apply to change and
// privileged tasks when the device's classes enforce them (Common 5.2), unless the job runs outside its windows
// (D25, the outside-window option).
func windowSpec(ctx context.Context, q db.Querier, st authz.State, task *payload.Task, eff risk.Level, outside bool) (*WindowSpec, error) {
	ws := &WindowSpec{Limits: baseline.Effective(st.Baseline, st.Classes)}
	if outside || eff == risk.ReadOnly || st.Baseline == nil || !ws.Limits.EnforceWindows {
		return ws, nil
	}
	var set *payload.Settings
	if _, env, _, err := settings.Latest(ctx, q, st.DeviceID); err != nil {
		return nil, err
	} else if env != nil {
		set = &payload.Settings{}
		if err := db.PayloadOf(env, set); err != nil {
			return nil, err
		}
	}
	ids := baseline.AllWindowIDs(st.Baseline, st.Classes)
	if set != nil {
		ids = set.MaintenanceWindowIDs
	}
	key := task.Action
	if key == "" {
		key = task.Kind
	}
	ws.Applies = true
	ws.Windows = baseline.Windows(st.Baseline, st.Classes, ids)
	ws.Margin = baseline.StartMargin(st.Baseline, st.Classes, set, key)
	return ws, nil
}

// WindowStatus is a job's position against its device's maintenance windows (N297): shown by the GUI and the
// admin API next to an approval request, and checked when an approval arrives.
type WindowStatus struct {
	JobID    string `json:"job_id"`
	DeviceID string `json:"device_id"`
	Applies  bool   `json:"applies"`          // windows apply to this job (change/privileged, enforce_windows, not outside-window)
	Fits     bool   `json:"fits"`             // an occurrence with the start margin starts before not_after
	Start    int64  `json:"start,omitempty"`  // that occurrence (fits), else the next one within max_advance_s (0: none)
	End      int64  `json:"end,omitempty"`    //
	Margin   int64  `json:"margin,omitempty"` // the start margin, seconds
	NotAfter int64  `json:"not_after"`
}

// String is the one-line form for messages and mmp-admin.
func (w WindowStatus) String() string {
	t := func(s int64) string { return time.Unix(s, 0).UTC().Format("2006-01-02 15:04 UTC") }
	switch {
	case !w.Applies:
		return "no maintenance window needed"
	case w.Fits:
		return fmt.Sprintf("next window %s to %s (start margin %d s) fits before not_after %s", t(w.Start), t(w.End), w.Margin, t(w.NotAfter))
	case w.Start > 0:
		return fmt.Sprintf("no window with %d s start margin before not_after %s; the next one opens %s", w.Margin, t(w.NotAfter), t(w.Start))
	}
	return fmt.Sprintf("no window with %d s start margin before not_after %s, nor within max_advance_s", w.Margin, t(w.NotAfter))
}

// CheckWindow computes the WindowStatus of a stored job (its signed envelope) at now. outside is the job's
// outside-window option (D25).
func CheckWindow(ctx context.Context, q db.Querier, installation string, raw []byte, outside bool, now int64) (*WindowStatus, error) {
	o, _, err := envelope.Open(raw, installation)
	if err != nil {
		return nil, err
	}
	var job payload.Job
	if _, err := o.Decode(&job); err != nil {
		return nil, err
	}
	out := &WindowStatus{JobID: job.JobID, DeviceID: job.DeviceID, NotAfter: job.NotAfter}
	st, task, err := State(ctx, q, installation, job.DeviceID)
	if err != nil {
		var re *RefusedError
		if errors.As(err, &re) { // a device no longer active: nothing to plan; the executor's own checks decide
			return out, nil
		}
		return nil, err
	}
	st.Task = task
	eff, _, code, _ := authz.Need(st, job.TaskDigest)
	if code != refusal.OK {
		return out, nil
	}
	te, _ := task(job.TaskDigest)
	var tp payload.Task
	if err := db.PayloadOf(te.Envelope, &tp); err != nil {
		return nil, err
	}
	spec, err := windowSpec(ctx, q, st, &tp, eff, outside)
	if err != nil {
		return nil, err
	}
	spec.status(out, now, job.NotBefore, job.NotAfter)
	return out, nil
}

func (s *WindowSpec) status(out *WindowStatus, now, nb, na int64) {
	out.Applies, out.Margin, out.NotAfter = s.Applies, max(s.Margin, 60), na // window.Next's minimum margin
	if !s.Applies {
		out.Fits = true
		return
	}
	if a, b, err := window.Fits(s.Windows, now, nb, na, s.Margin); err == nil {
		out.Fits, out.Start, out.End = true, a, b
		return
	}
	if a, b, err := window.Next(s.Windows, max(now, nb), s.Margin, s.Limits.MaxAdvanceS); err == nil {
		out.Start, out.End = a, b
	}
}

// NoWindowError is the E_NO_WINDOW refusal with the job's window status.
func NoWindowError(w *WindowStatus) error {
	return &RefusedError{refusal.NoWindow, fmt.Errorf("job %s on device %s: %s", w.JobID, w.DeviceID, w)}
}
