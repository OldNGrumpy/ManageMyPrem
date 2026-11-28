// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package run is the task runner interface (LLD Client 6). run/linux starts transient systemd units (6.1);
// run/stub is a TEST-ONLY runner without isolation for environments without systemd (the cloud CI container).
package run

import (
	"context"

	"mmp/common/payload"
)

// Spec is one run of a script task.
type Spec struct {
	RunID       string
	Interpreter string // bash or sh (Common 5.4.3)
	Body        string // the verified task body
	Stdin       []byte // the input document (Common 5.4.3)
	Env         map[string]string
	TimeoutS    int64
}

// Outcome is what a finished run left behind. The runner reads the output files with the checks of 6.3 (R151);
// a refused stream is reported in OutputErrors and not read.
type Outcome struct {
	ExitCode     *int64
	Termination  string // "", "timeout" or "killed"
	Stdout       []byte // raw, at most MaxRead
	Stderr       []byte
	Result       []byte // result.json, at most MaxResult + 1 bytes
	OutputErrors []payload.OutputError
	StartedAt    int64
	FinishedAt   int64
	Isolation    string // non-empty: sandbox-run's effect check failed (exit 97, 6.1); the task never ran
}

// Limits for reading output.
const (
	MaxRead   = 8 << 20   // per stream; LimitFSIZE keeps unprivileged files at 2 MiB anyway
	MaxResult = 256 << 10 // result.json (D33)
)

// Runner starts and observes task runs.
type Runner interface {
	// Available is the isolation self-test (6.4) for the unprivileged profile: ok, and the failing reasons.
	Available() (bool, []string)
	// Start prepares the run directory and starts the run; it returns the unit name or PID for the journal.
	Start(ctx context.Context, s Spec) (string, error)
	// Wait blocks until the run has ended, reads its output and removes the run directory. timeoutS is the task's
	// timeout_s, to tell a timeout from a run that ended on its own.
	Wait(ctx context.Context, runID string, timeoutS int64) (Outcome, error)
	// Recover is for a run found "started" at executor start (5.5): running → Wait can reattach; ended → its
	// outcome; unknown → interrupted.
	Recover(runID string) (running bool, ended bool)
}
