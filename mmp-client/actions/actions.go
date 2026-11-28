// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package actions is the interface between the executor's job engine and the built-in actions (LLD Client 8,
// Common 5.4.3).
package actions

import (
	"context"

	"mmp/common/payload"
)

// Action is a built-in action (LLD Client 8, Common 5.4.3). Run gets typed parameters and returns the result object
// itself (RESULT.structured), never through a file.
type Action interface {
	// Declaration is what a manifest for this action must equal or narrow (Common 5.4.3).
	Declaration() Declaration
	Run(ctx context.Context, req Request) Outcome
}

// Declaration is an action's fixed contract.
type Declaration struct {
	Params  map[string]payload.ParamSpec
	Reboot  string // never, may, always
	Network string
	Format  string // json
}

// Request is one run of a built-in.
type Request struct {
	Action   string
	JobID    string
	Task     *payload.Task // the verified manifest (client.update reads client_target and artifact)
	RunID    string
	Params   map[string]any
	TimeoutS int64
}

// Outcome is what a built-in left. Failed with Structured: a failure the result object explains (e.g. a scan
// with reason); Failed without: Termination ("timeout") or Detail (on stderr).
type Outcome struct {
	Structured  map[string]any
	Failed      bool
	Exit        int64
	Termination string
	// Interrupted: the action was stopped while it changed the system (a wua.install killed by its timeout during the
	// install, LLD Client 8.5 V12): the RESULT is interrupted, the server reconciles it from inventory (R111, R138).
	Interrupted bool
	Stdout      string
	Detail      string
	StartedAt   int64
	FinishedAt  int64
	// Pending: the action handed off to something that outlives the executor (client.update's installer); the job
	// engine waits for Waiter.Outcome instead of writing a RESULT now (LLD Client 8.9).
	Pending bool
}

// Waiter is an action whose result is decided later, possibly by another executor process (client.update): Outcome
// returns the final outcome once there is one.
type Waiter interface {
	Outcome(jobID string) (Outcome, bool)
}
