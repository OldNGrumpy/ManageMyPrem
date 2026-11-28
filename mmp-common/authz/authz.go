// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package authz is the executor's job authorization pipeline, authz.AuthorizeJob (LLD Common 8). It is a pure
// function over the state the caller passes in: no I/O, no clock. The executor runs it at intake and again at task
// start (LLD Client 5.3, 5.4); the server runs the same steps before it signs a job (LLD Server 7.2).
//
// Modes "none" (slice 1), "approval" (slice 2b: Common 6.2, 6.5, 8.1, VerifyApprovals) and "standing" (slice 10:
// 5.10, 8.1, package standing) are complete, and so are the windows (step 6a). Artifacts (step 10) are the sha256
// kind of client.update (slice 7); authenticode and winget-index come with the Windows slices.
package authz

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"mmp/common/artifact"
	"slices"
	"strconv"
	"strings"

	"mmp/common/baseline"
	"mmp/common/canon"
	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/merkle"
	"mmp/common/payload"
	"mmp/common/policy"
	"mmp/common/refusal"
	"mmp/common/risk"
	"mmp/common/semantic"
	"mmp/common/standing"
	"mmp/common/window"
)

type Phase int

const (
	Intake Phase = iota // submit_job
	Start               // the scheduler, right before queued → started
)

// TaskEntry is what the executor holds for a task digest.
type TaskEntry struct {
	Envelope []byte // the TASK envelope as installed
	Active   bool   // listed by the active CATALOG (D1)
	Revoked  bool   // its digest or task_id is revoked (slice 5: revocations; always false in slice 1)
}

// JournalEntry is a job's row in the execution journal (LLD Client 5.5).
type JournalEntry struct {
	Digest string
	State  string
	// Outcome is the executor's own outcome of a finished job whose result has one: wua.install's install outcome
	// (ok, nothing_to_do, failed; wua.InstallOutcome). Empty otherwise. Read by step 7a (after_job, N232).
	Outcome string
}

// State is the executor state the pipeline reads.
type State struct {
	InstallationID        string
	DeviceID              string // from the installed DEVICE_RECORD; empty before one is installed
	OSFamily              string // DEVICE_RECORD.os_family
	OSVersion             string // the running OS version (e.g. /etc/os-release VERSION_ID); "" = unknown, family only
	Classes               []string
	Policy                *payload.Policy
	Baseline              *payload.Baseline // nil when none is held
	Settings              *payload.Settings // the held SETTINGS; nil when none is held (window selection, 6a)
	Task                  func(digest string) (TaskEntry, bool)
	Journal               func(jobID string) (JournalEntry, bool)
	RiskHistory           func(taskID string) risk.Level // "" when the task never ran
	TimeHighWater         int64
	ClientSecurityVersion int64
	UpdateFailed          bool
	SandboxEnforceable    bool // the restricted root profile passed the self-test (LLD Client 6.4)
	// CanRun is step 11: whether this executor can isolate the task as it needs (run_as, network, sandbox).
	CanRun func(t *payload.Task) (refusal.Code, error)
	// Counters is the highest sign count seen per approver key ID (Common 6.2 step 5); nil means none.
	Counters func(keyID string) uint32
	// ApproverRevoked reports an approver key revoked by REVOCATION kind approver_key (Common 5.7); nil means none.
	ApproverRevoked func(keyID string) bool
	// StandingRevoked reports a standing approval revoked by REVOCATION kind standing_id; nil means none.
	StandingRevoked func(standingID string) bool
	// StandingUsage is the number of jobs of the standing approval started on this device on day (standing.Day,
	// D13); nil means none.
	StandingUsage func(standingID, day string) int64
}

// Auth is what travels with a job besides its envelope (Common 10.1, 11): the APPROVAL envelopes and, for a job of a
// batch, the unsigned batch proof (6.5, F1) as JSON {root, index, count, proof}.
type Auth struct {
	Approvals  [][]byte
	BatchProof []byte
	// Deferred is the server's pre-check when it creates an approval-mode job (LLD Server 7.2 step 2): the approvals
	// don't exist yet, so step 5 checks only that the mode fits the need. Executors never set it.
	Deferred bool
	// Standing is the STANDING_APPROVAL envelope of a standing-mode job (Common 10.1).
	Standing []byte
}

// ApprovalUse is one verified approval of a job.
type ApprovalUse struct {
	ApprovalID        string
	Digest            string
	Role              string // approve or request
	UserID            string
	KeyID             string
	Origin            string
	SignCount         uint32
	CounterRegression bool // W_COUNTER_REGRESSION (Common 6.2 step 5): accepted, reported
	ExpiresAt         int64
}

// Decision is an authorized job.
type Decision struct {
	Opened     *envelope.Opened
	Job        payload.Job
	JobDigest  string
	TaskEnv    *envelope.Opened
	Task       *payload.Task
	TaskDigest string
	Risk       risk.Level
	Need       string         // "none" or "approval"
	Params     map[string]any // canon values (string, int64, bool, []any of string) with defaults applied
	Approvals  []ApprovalUse  // mode approval: the approvals that authorized the job
	// OutsideWindow: an approve-role approval carries outside_window true (D25; used by window evaluation, slice 3).
	OutsideWindow bool
	// Standing: mode standing, the verified standing approval (its usage is counted at start, D13).
	Standing *standing.Verified
}

func refuse(code refusal.Code, format string, a ...any) (*Decision, refusal.Code, error) {
	return nil, code, fmt.Errorf("authz: "+format, a...)
}

// Authenticate is steps 1 and 2: envelope rules, type JOB, installation, device_id = own, and the job signature
// by a current server job key valid at issued_at, with that key's registered alg. LLD Client 5.3 step 1 runs only
// this before the journal lookup.
func Authenticate(raw []byte, st State) (*envelope.Opened, *payload.Job, refusal.Code, error) {
	o, code, err := envelope.Open(raw, st.InstallationID)
	if code != refusal.OK {
		return nil, nil, code, err
	}
	if o.Env.Type != "JOB" {
		return nil, nil, refusal.Envelope, errors.New("authz: not a JOB")
	}
	if st.Policy == nil {
		return nil, nil, refusal.SigJob, errors.New("authz: no policy installed")
	}
	all := map[string]envelope.Key{}
	for _, k := range st.Policy.ServerJobKeys {
		if key, ok := policy.KeyFor(k.KeyID, k.Alg, k.Pub); ok {
			all[k.KeyID] = key
		}
	}
	valid := o.ValidKeys(all) // step 4 of 4.5 before the payload is parsed
	if len(valid) == 0 {
		return nil, nil, refusal.SigJob, errors.New("authz: no valid server job key signature")
	}
	var job payload.Job
	if code, _, err := o.DecodeChecked(&job); code != refusal.OK {
		return nil, nil, code, err
	}
	if st.DeviceID == "" || job.DeviceID != st.DeviceID {
		return nil, nil, refusal.Device, errors.New("authz: job is for another device (or no device record installed)")
	}
	at := policy.JobKeysAt(st.Policy, job.IssuedAt)
	if !slices.ContainsFunc(valid, func(id string) bool { _, ok := at[id]; return ok }) {
		return nil, nil, refusal.SigJob, errors.New("authz: job key not valid at issued_at")
	}
	return o, &job, refusal.OK, nil
}

// IntakeDigest identifies a JOB refused at intake authentication in STATUS.intake_rejected (N145): the object
// digest of the received envelope (Common 4.2, over its own type, ver and installation_id), or, when it fails
// Common 4.5 steps 1–3 under its own installation_id, the SHA-256 of the raw bytes as received.
func IntakeDigest(raw []byte) string {
	var e envelope.Envelope
	if canon.Decode(raw, &e) == nil {
		if o, code, _ := envelope.Open(raw, e.InstallationID); code == refusal.OK {
			return o.DigestString()
		}
	}
	d := sha256.Sum256(raw)
	return ids.FormatDigest(d[:])
}

// AuthorizeJob runs every step of Common 8 for the phase, with the approvals and batch proof delivered with the job.
func AuthorizeJob(phase Phase, raw []byte, auth Auth, st State, now int64) (*Decision, refusal.Code, error) {
	// 1, 2
	o, job, code, err := Authenticate(raw, st)
	if code != refusal.OK {
		return nil, code, err
	}
	d := &Decision{Opened: o, Job: *job, JobDigest: o.DigestString()}
	pol := st.Policy

	// 2a: journal
	j, inJournal := st.Journal(job.JobID)
	switch phase {
	case Intake:
		if inJournal {
			return refuse(refusal.Replay, "job_id already in the journal")
		}
	case Start:
		if !inJournal || j.State != "queued" || j.Digest != d.JobDigest {
			return refuse(refusal.Replay, "job not queued in the journal with this digest")
		}
	}
	if job.AfterJob != nil && job.AfterJob.JobID == job.JobID { // N232: a job can't follow itself
		return refuse(refusal.Schema, "after_job names the job itself")
	}
	// 2b
	if job.PolicyVersion < pol.MinJobPolicyVersion {
		return refuse(refusal.StalePolicy, "policy_version %d below min_job_policy_version %d", job.PolicyVersion, pol.MinJobPolicyVersion)
	}

	// 3: task known, active, not revoked, not expired; OS
	te, ok := st.Task(job.TaskDigest)
	if !ok {
		return refuse(refusal.TaskUnknown, "task digest not held")
	}
	to, code, err := envelope.Open(te.Envelope, st.InstallationID)
	if code != refusal.OK {
		return nil, code, err
	}
	var task payload.Task
	if code, _, err := to.DecodeChecked(&task); code != refusal.OK {
		return nil, code, err
	}
	tv, _ := canon.Parse(to.PayloadBytes)
	if code, path := semantic.Check("TASK", tv); code != refusal.OK {
		return refuse(code, "task fails the semantic checks at %s", path)
	}
	if to.DigestString() != job.TaskDigest {
		return refuse(refusal.TaskUnknown, "held task has another digest")
	}
	if !te.Active {
		return refuse(refusal.TaskUnknown, "task not in the active catalog")
	}
	if te.Revoked {
		return refuse(refusal.TaskRevoked, "task revoked")
	}
	if task.ExpiresAt != nil && now > *task.ExpiresAt {
		return refuse(refusal.TaskExpired, "task expired")
	}
	if !osMatches(task.OS, st.OSFamily, st.OSVersion) {
		return refuse(refusal.OS, "task not for %s %s", st.OSFamily, st.OSVersion)
	}
	d.TaskEnv, d.Task, d.TaskDigest = to, &task, job.TaskDigest

	// 4: catalog threshold for the effective risk, currently trusted signers
	eff, code := risk.Effective(riskInput(&task, job.TaskDigest, pol, st))
	if code != refusal.OK {
		return refuse(code, "task risk invalid")
	}
	d.Risk = eff
	if n := int64(len(to.ValidKeys(policy.CatalogKeys(pol)))); n < policy.CatalogThreshold(pol, string(eff)) || n < 1 {
		return refuse(refusal.CatalogSig, "task signed by %d catalog signers, %s needs %d", n, eff, policy.CatalogThreshold(pol, string(eff)))
	}

	// 5: execution authorization (8.1)
	lim := baseline.Effective(st.Baseline, st.Classes)
	d.Need = NeedFor(eff, lim)
	switch job.Authorization.Mode {
	case "none":
		if d.Need != "none" {
			return refuse(refusal.ApprovalMissing, "%s task needs an approval", eff)
		}
	case "approval":
		if !auth.Deferred {
			uses, outside, code, err := VerifyApprovals(pol, st.InstallationID, d.JobDigest, job, auth, st.Counters, st.ApproverRevoked, now)
			if code != refusal.OK {
				return nil, code, err
			}
			d.Approvals, d.OutsideWindow = uses, outside
		}
	case "standing":
		sv, code, err := verifyStanding(phase, d, &task, auth, st, lim, now)
		if code != refusal.OK {
			return nil, code, err
		}
		d.Standing = sv
	default:
		return refuse(refusal.Schema, "authorization mode")
	}
	// client.update never installs a target below the minimum (LLD Client 8.9 step 2).
	if task.Kind == "builtin" && task.Action == "client.update" {
		if task.ClientTarget == nil || task.ClientTarget.SecurityVersion < pol.MinClientSecurityVersion {
			return refuse(refusal.TaskInvalid, "client.update target below min_client_security_version")
		}
	}
	// Client update state (8.1, D10), with the recovery exception (D24): a fully authorized client.update whose
	// target meets the minimum (checked just above) is the only privileged job that may run.
	if eff == risk.Privileged && (st.UpdateFailed || st.ClientSecurityVersion < pol.MinClientSecurityVersion) &&
		!(task.Kind == "builtin" && task.Action == "client.update") {
		return refuse(refusal.UpdateFailedState, "client below min_client_security_version or update failed")
	}

	// 6: baseline
	if eff != risk.ReadOnly && !lim.Known {
		return refuse(refusal.Baseline, "device class missing from the baseline: read-only tasks only")
	}
	if lim.Any {
		if job.NotAfter-job.NotBefore > lim.MaxValidity(string(eff)) {
			return refuse(refusal.Baseline, "job window longer than max_validity_s")
		}
		if phase == Intake && job.NotBefore-now > lim.MaxAdvanceS {
			return refuse(refusal.Baseline, "not_before beyond max_advance_s")
		}
	}
	// 6a: windows (D25), at start only: intake accepts a job whose window isn't open yet, and the scheduler keeps it
	// queued while this step answers E_WINDOW (LLD Client 5.4). read-only tasks are never restricted (5.2). An
	// approve-role approval with outside_window true overrides both the maintenance and the reboot window.
	if phase == Start && eff != risk.ReadOnly && lim.EnforceWindows && !d.OutsideWindow {
		if code, err := windows(st, &task, job, now); code != refusal.OK {
			return nil, code, err
		}
	}

	// 7: time (9.1)
	tol := pol.Time.ToleranceS
	if now < st.TimeHighWater-tol {
		return refuse(refusal.Clock, "clock behind the time high-water mark")
	}
	if job.IssuedAt > now+tol {
		return refuse(refusal.Clock, "issued_at ahead of the local clock")
	}
	if now > job.NotAfter+tol {
		return refuse(refusal.Expired, "job window ended")
	}
	if now < job.NotBefore-tol {
		advance := phase == Intake && lim.Any && job.NotBefore-now <= lim.MaxAdvanceS
		if !advance {
			return refuse(refusal.NotYet, "job window not started")
		}
	}
	// 7a: after_job (N232), at start only, after the time check so a waiting job still expires: the job named there
	// must be finished in this executor's journal (and a wua.install with outcome ok). Until it is final the job
	// waits (E_WINDOW, as for a window); any other end refuses it.
	if phase == Start && job.AfterJob != nil {
		e, known := st.Journal(job.AfterJob.JobID)
		if code, err := AfterJob(job.AfterJob, e, known); code != refusal.OK {
			return nil, code, err
		}
	}

	// 9: parameters
	jv, _ := canon.Parse(o.PayloadBytes)
	given, _ := jv.(map[string]any)["params"].(map[string]any)
	sv, _ := tv.(map[string]any)["params"].(map[string]any)
	params, err := Params(sv, given)
	if err != nil {
		return refuse(refusal.Params, "%v", err)
	}
	if d.Standing != nil {
		e, _ := standing.Entry(&d.Standing.SA, task.TaskID, d.TaskDigest)
		if err := standing.CheckValues(e.ParamConstraints, params); err != nil {
			return refuse(refusal.Params, "%v", err)
		}
	}
	d.Params = params

	// 10: artifacts
	if task.Network == "artifact" {
		// Slice 7: content-addressed sha256 artifacts (client.update); authenticode and winget-index come later.
		if _, err := artifact.ContentURL(task.Artifact); err != nil {
			return refuse(refusal.Artifact, "%v", err)
		}
	}
	// 11: isolation
	if st.CanRun == nil {
		return refuse(refusal.Isolation, "no runner")
	}
	if code, err := st.CanRun(&task); code != refusal.OK {
		return nil, code, err
	}
	return d, refusal.OK, nil
}

// verifyStanding is step 5 for mode standing (Common 8.1): allowed by every class's baseline, the delivered
// STANDING_APPROVAL is the job's, passes 4.5 with its threshold, isn't revoked, is valid (at intake: the job's
// window overlaps the validity; at start: now within it), covers this device and task (and digest, when listed);
// at start its window_ids (when listed) hold now (else the job waits, E_WINDOW) and the day's quota isn't used up.
// The parameter constraints are checked with step 9.
func verifyStanding(phase Phase, d *Decision, task *payload.Task, auth Auth, st State, lim baseline.Limits, now int64) (*standing.Verified, refusal.Code, error) {
	no := func(code refusal.Code, f string, a ...any) (*standing.Verified, refusal.Code, error) {
		return nil, code, fmt.Errorf("authz: "+f, a...)
	}
	if !lim.Known || !lim.AllowStandingApprovals {
		return no(refusal.StandingDisallowed, "the baseline doesn't allow standing approvals for this device's classes")
	}
	if len(auth.Standing) == 0 {
		return no(refusal.StandingNoMatch, "standing-mode job delivered without its standing approval")
	}
	counters := map[string]uint32{}
	v, code, err := standing.Verify(auth.Standing, st.InstallationID, st.Policy, counters)
	if code != refusal.OK {
		return nil, code, err
	}
	sa := &v.SA
	if sa.StandingID != d.Job.Authorization.StandingID {
		return no(refusal.StandingNoMatch, "standing approval %s, the job names %s", sa.StandingID, d.Job.Authorization.StandingID)
	}
	if st.StandingRevoked != nil && st.StandingRevoked(sa.StandingID) {
		return no(refusal.StandingExpired, "standing approval %s is revoked", sa.StandingID)
	}
	switch {
	case now > sa.ValidUntil:
		return no(refusal.StandingExpired, "standing approval expired")
	case phase == Intake && (d.Job.NotAfter <= sa.ValidFrom || d.Job.NotBefore >= sa.ValidUntil):
		return no(refusal.StandingExpired, "the job's window lies outside the standing approval's validity")
	case phase == Start && now < sa.ValidFrom:
		return no(refusal.StandingExpired, "standing approval not valid yet")
	}
	if !standing.Covers(sa, st.DeviceID, st.Classes) {
		return no(refusal.StandingNoMatch, "standing approval doesn't cover this device or its classes")
	}
	if _, ok := standing.Entry(sa, task.TaskID, d.TaskDigest); !ok {
		return no(refusal.StandingNoMatch, "standing approval doesn't cover task %s (%s)", task.TaskID, d.TaskDigest)
	}
	if phase == Start {
		if len(sa.WindowIDs) > 0 {
			in, err := window.Inside(baseline.Windows(st.Baseline, st.Classes, sa.WindowIDs), now)
			if err != nil || !in {
				return no(refusal.Window, "outside the standing approval's windows %v (waits)", sa.WindowIDs)
			}
		}
		var used int64
		if st.StandingUsage != nil {
			used = st.StandingUsage(sa.StandingID, standing.Day(now))
		}
		if used >= sa.MaxJobsPerDevicePerDay {
			return no(refusal.StandingQuota, "%d of %d jobs today already started", used, sa.MaxJobsPerDevicePerDay)
		}
	}
	return v, refusal.OK, nil
}

// NeedFor is 8.1's need: approval for privileged tasks, and for change tasks where the device classes' baseline
// requires it (or no baseline limits apply).
func NeedFor(eff risk.Level, lim baseline.Limits) string {
	switch {
	case eff == risk.Privileged:
		return "approval"
	case eff == risk.Change && (lim.ApprovalRequiredForChange || !lim.Any):
		return "approval"
	}
	return "none"
}

// Need is the server's 7.2 step 3 input: the effective risk of the task and the need for this device, computed
// with the same rules as the pipeline.
func Need(st State, taskDigest string) (risk.Level, string, refusal.Code, error) {
	te, ok := st.Task(taskDigest)
	if !ok {
		return "", "", refusal.TaskUnknown, errors.New("authz: task digest not held")
	}
	to, code, err := envelope.Open(te.Envelope, st.InstallationID)
	if code != refusal.OK {
		return "", "", code, err
	}
	var task payload.Task
	if code, _, err := to.DecodeChecked(&task); code != refusal.OK {
		return "", "", code, err
	}
	eff, code := risk.Effective(riskInput(&task, taskDigest, st.Policy, st))
	if code != refusal.OK {
		return "", "", code, errors.New("authz: task risk invalid")
	}
	return eff, NeedFor(eff, baseline.Effective(st.Baseline, st.Classes)), refusal.OK, nil
}

// VerifyApprovals is step 5 for mode "approval" (Common 8.1), shared by the executor (intake and start) and the
// server (LLD Server 7.4, before it stores an approval and moves jobs to ready):
//   - every delivered APPROVAL passes Common 4.5 and 6.2 against the current policy's approvers and approval_rules
//     (envelope.VerifyWebAuthn: one WebAuthn entry, the key's approver = user_id, role, origin allowed for the kind,
//     UP and UV, device-bound rule, signature), its schema, and its key isn't revoked;
//   - each is unexpired now (also at start, D31) and lives no longer than approval_rules.approval_max_age_s;
//   - its subject is this job's digest, or the batch root and count of the job's batch with a valid Merkle proof
//     (6.5, merkle.Verify; the job must carry authorization.batch_id);
//   - there is an approve-role approval; with require_distinct_approver also a request-role approval by a different
//     user (E_SAME_APPROVER when the only requests are by the approving user, E_APPROVAL_MISSING when there are none).
//
// A failing approval refuses the job with its code; the server delivers only the approvals of the job.
func VerifyApprovals(pol *payload.Policy, installation, jobDigest string, job *payload.Job, auth Auth,
	counters func(string) uint32, revoked func(string) bool, now int64) ([]ApprovalUse, bool, refusal.Code, error) {
	bad := func(code refusal.Code, f string, a ...any) ([]ApprovalUse, bool, refusal.Code, error) {
		return nil, false, code, fmt.Errorf("authz: "+f, a...)
	}
	if len(auth.Approvals) == 0 {
		return bad(refusal.ApprovalMissing, "approval-mode job delivered without approvals")
	}
	var proof *merkle.Proof
	if len(auth.BatchProof) > 0 {
		proof = new(merkle.Proof)
		if err := canon.Decode(auth.BatchProof, proof); err != nil {
			return bad(refusal.ApprovalInvalid, "batch proof: %v", err)
		}
	}
	rules := pol.ApprovalRules.WebAuthn()
	var uses []ApprovalUse
	outside := false
	for i, raw := range auth.Approvals {
		o, code, err := envelope.Open(raw, installation)
		if code != refusal.OK {
			if code == refusal.Envelope || code == refusal.Schema || code == refusal.NonCanonical {
				code = refusal.ApprovalInvalid
			}
			return bad(code, "approval %d: %v", i+1, err)
		}
		if o.Env.Type != "APPROVAL" {
			return bad(refusal.ApprovalInvalid, "approval %d is a %s", i+1, o.Env.Type)
		}
		cmap := map[string]uint32{}
		if counters != nil {
			for _, s := range o.Env.Sigs {
				cmap[s.KeyID] = counters(s.KeyID)
			}
		}
		out := o.VerifyWebAuthn(pol.Approvers, rules, cmap)
		if out.Code != refusal.OK {
			return bad(out.Code, "approval %d: %v", i+1, out.Err)
		}
		var a payload.Approval
		if code, path, err := o.DecodeChecked(&a); code != refusal.OK {
			return bad(refusal.ApprovalInvalid, "approval %d: %s at %s: %v", i+1, code, path, err)
		}
		res := out.Entries[0].Result
		if revoked != nil && revoked(res.KeyID) {
			return bad(refusal.ApprovalInvalid, "approval %d: approver key %s revoked", i+1, res.KeyID)
		}
		if now > a.ExpiresAt {
			return bad(refusal.ApprovalExpired, "approval %d expired at %d", i+1, a.ExpiresAt)
		}
		if max := pol.ApprovalRules.ApprovalMaxAgeS; max > 0 && a.ExpiresAt-a.CreatedAt > max {
			return bad(refusal.ApprovalExpired, "approval %d lives longer than approval_max_age_s", i+1)
		}
		if a.CreatedAt > now+pol.Time.ToleranceS {
			return bad(refusal.ApprovalInvalid, "approval %d created in the future", i+1)
		}
		switch {
		case a.Subject.JobDigest != "":
			if a.Subject.JobDigest != jobDigest {
				return bad(refusal.ApprovalInvalid, "approval %d is for another job", i+1)
			}
		default:
			if job.Authorization.BatchID == "" || proof == nil {
				return bad(refusal.ApprovalInvalid, "approval %d is for a batch, the job carries no batch_id or proof", i+1)
			}
			if code, reason := merkle.Verify(jobDigest, *proof, merkle.Subject{BatchRoot: a.Subject.BatchRoot, Count: int(a.Subject.Count)}); code != refusal.OK {
				return bad(code, "approval %d: batch proof %s", i+1, reason)
			}
		}
		if a.Role == "approve" && a.OutsideWindow != nil && *a.OutsideWindow {
			outside = true
		}
		uses = append(uses, ApprovalUse{ApprovalID: a.ApprovalID, Digest: o.DigestString(), Role: a.Role, UserID: a.UserID, KeyID: res.KeyID,
			Origin: res.Origin, SignCount: res.SignCount, CounterRegression: res.CounterRegression, ExpiresAt: a.ExpiresAt})
	}
	return CheckRoles(pol, uses, outside)
}

// CheckRoles is the role rule of 8.1 over verified approvals: an approve-role approval, and with
// require_distinct_approver a request-role approval by a different user.
func CheckRoles(pol *payload.Policy, uses []ApprovalUse, outside bool) ([]ApprovalUse, bool, refusal.Code, error) {
	approvers, requesters := map[string]bool{}, map[string]bool{}
	for _, u := range uses {
		if u.Role == "approve" {
			approvers[u.UserID] = true
		} else {
			requesters[u.UserID] = true
		}
	}
	if len(approvers) == 0 {
		return nil, false, refusal.ApprovalMissing, errors.New("authz: no approve-role approval")
	}
	if pol.ApprovalRules.RequireDistinctApprover {
		if len(requesters) == 0 {
			return nil, false, refusal.ApprovalMissing, errors.New("authz: require_distinct_approver: no request-role approval")
		}
		distinct := false
		for r := range requesters {
			for a := range approvers {
				if r != a {
					distinct = true
				}
			}
		}
		if !distinct {
			return nil, false, refusal.SameApprover, errors.New("authz: require_distinct_approver: the requester also approved")
		}
	}
	return uses, outside, refusal.OK, nil
}

func riskInput(t *payload.Task, digest string, pol *payload.Policy, st State) risk.Task {
	in := risk.Task{Kind: t.Kind, Action: t.Action, Declared: risk.Level(t.Risk), RunAs: t.RunAs, Network: t.Network,
		Reboot: t.Reboot, SandboxRestricted: t.Sandbox != nil, SandboxEnforceable: st.SandboxEnforceable}
	for _, f := range pol.RiskFloors {
		if f.TaskID == t.TaskID {
			in.PolicyFloor = risk.Higher(risk.Level(f.MinRisk), in.PolicyFloor)
		}
	}
	for _, e := range pol.RiskExceptions {
		if e.TaskID == t.TaskID && e.TaskDigest == digest {
			in.Exception = true
		}
	}
	if st.RiskHistory != nil {
		in.History = st.RiskHistory(t.TaskID)
	}
	return in
}

// osMatches: the device's family is listed and its version is at least min_version, compared as dot-separated
// numbers ("22.04" < "24.04"); a non-numeric component compares as a string. An empty version (unknown: the
// server before it has the device's inventory) checks the family only.
func osMatches(list []payload.TaskOS, family, version string) bool {
	for _, o := range list {
		if o.Family == family && (version == "" || CompareVersions(version, o.MinVersion) >= 0) {
			return true
		}
	}
	return false
}

// CompareVersions compares dot-separated versions: numeric components numerically, others as strings; a missing
// component counts as 0.
func CompareVersions(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < max(len(as), len(bs)); i++ {
		x, y := "0", "0"
		if i < len(as) && as[i] != "" {
			x = as[i]
		}
		if i < len(bs) && bs[i] != "" {
			y = bs[i]
		}
		nx, ex := strconv.ParseInt(x, 10, 64)
		ny, ey := strconv.ParseInt(y, 10, 64)
		switch {
		case ex == nil && ey == nil && nx != ny:
			if nx < ny {
				return -1
			}
			return 1
		case (ex != nil || ey != nil) && x != y:
			return strings.Compare(x, y)
		}
	}
	return 0
}

// Params is step 9: the job's parameters against the task's specs (5.4.1), as parsed trees (canon values). Unknown
// parameters, wrong types, values outside the spec and missing required parameters are refused; absent parameters
// with a default get it. A pattern is matched with semantic.MatchParam (the whole value, R221).
func Params(specs map[string]any, given map[string]any) (map[string]any, error) {
	out := map[string]any{}
	for name, v := range given {
		spec, ok := specs[name].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("unknown parameter %q", name)
		}
		if err := checkValue(spec, v); err != nil {
			return nil, fmt.Errorf("parameter %q: %w", name, err)
		}
		out[name] = v
	}
	for name, s := range specs {
		if _, has := out[name]; has {
			continue
		}
		spec, _ := s.(map[string]any)
		if def, has := spec["default"]; has {
			if err := checkValue(spec, def); err != nil {
				return nil, fmt.Errorf("default of %q: %w", name, err)
			}
			out[name] = def
		} else if spec["required"] == true {
			return nil, fmt.Errorf("required parameter %q missing", name)
		}
	}
	return out, nil
}

func num(m map[string]any, k string) (int64, bool) { n, ok := m[k].(int64); return n, ok }

func checkString(spec map[string]any, v any) error {
	s, ok := v.(string)
	if !ok {
		return errors.New("not a string")
	}
	if n, _ := num(spec, "max_len"); int64(len([]rune(s))) > n {
		return errors.New("longer than max_len")
	}
	if e, has := spec["enum"].([]any); has && !slices.Contains(e, any(s)) {
		return errors.New("not in enum")
	}
	if p, has := spec["pattern"].(string); has {
		if ok, err := semantic.MatchParam(p, s); err != nil || !ok {
			return errors.New("doesn't match pattern")
		}
	}
	return nil
}

func checkValue(spec map[string]any, v any) error {
	switch spec["type"] {
	case "string":
		return checkString(spec, v)
	case "int":
		n, ok := v.(int64)
		lo, _ := num(spec, "min")
		hi, _ := num(spec, "max")
		if !ok || n < lo || n > hi {
			return errors.New("not an integer within min..max")
		}
	case "bool":
		if _, ok := v.(bool); !ok {
			return errors.New("not a boolean")
		}
	case "string_list":
		xs, ok := v.([]any)
		mx, _ := num(spec, "max_items")
		if !ok || int64(len(xs)) > mx {
			return errors.New("not a list within max_items")
		}
		items, _ := spec["items"].(map[string]any)
		for i, x := range xs {
			if err := checkString(items, x); err != nil {
				return fmt.Errorf("item %d: %w", i, err)
			}
		}
	default:
		return errors.New("unknown parameter type")
	}
	return nil
}

// windows is step 6a for a change/privileged job on a device whose classes enforce windows: inside the maintenance
// windows that SETTINGS selects (every class of the device has one open), with the start margin left (R110); a
// reboot-capable task also inside the classes' reboot windows. A job that can still fit before not_after waits
// (E_WINDOW); one that can't is E_START_MARGIN. Without valid SETTINGS no window is selected: the job waits.
func windows(st State, task *payload.Task, job *payload.Job, now int64) (refusal.Code, error) {
	if st.Policy != nil && now > job.NotAfter+st.Policy.Time.ToleranceS {
		return refusal.Expired, errors.New("authz: job window ended while it waited")
	}
	if st.Settings == nil || baseline.ValidateSettings(st.Baseline, st.Classes, st.Settings) != nil {
		return refusal.Window, errors.New("authz: no valid SETTINGS selects a maintenance window")
	}
	ws := baseline.Windows(st.Baseline, st.Classes, st.Settings.MaintenanceWindowIDs)
	key := task.Action
	if key == "" {
		key = task.Kind
	}
	margin := baseline.StartMargin(st.Baseline, st.Classes, st.Settings, key)
	start, _, err := window.Next(ws, now, margin, max(job.NotAfter-now, 0))
	if err != nil {
		if errors.Is(err, window.ErrNone) {
			return refusal.StartMargin, fmt.Errorf("authz: no maintenance window with %d s left before not_after", margin)
		}
		return refusal.Window, fmt.Errorf("authz: %v", err)
	}
	if start > now {
		return refusal.Window, errors.New("authz: outside the maintenance windows (waits)")
	}
	if task.Reboot != "never" {
		if rw := baseline.RebootWindows(st.Baseline, st.Classes); len(rw) > 0 {
			in, err := window.Inside(rw, now)
			if err != nil {
				return refusal.Window, fmt.Errorf("authz: %v", err)
			}
			if !in {
				return refusal.Window, errors.New("authz: outside the reboot windows (waits)")
			}
		}
	}
	return refusal.OK, nil
}

// executorFinal are the final journal states of the executor (Common 5.13 RESULT states other than queued/started).
var executorFinal = map[string]bool{"finished": true, "failed": true, "interrupted": true, "refused": true, "expired": true,
	"cancelled": true}

// AfterJob is step 7a (N232): whether a job with after_job a may start, given the journal entry e of the job it names
// (known: e is in the journal). OK: that job finished (a wua.install with install outcome ok, an outcome of
// nothing_to_do or failed doesn't count). E_WINDOW: wait, that job isn't in the journal yet or hasn't ended.
// E_AFTER_JOB: that job ended in another state, or the journal holds another job under its ID (digest differs).
func AfterJob(a *payload.AfterJob, e JournalEntry, known bool) (refusal.Code, error) {
	switch {
	case !known:
		return refusal.Window, fmt.Errorf("authz: waits for job %s (after_job), not received yet", a.JobID)
	case e.Digest != a.JobDigest:
		return refusal.AfterJob, fmt.Errorf("authz: after_job %s: the journal holds another job digest", a.JobID)
	case !executorFinal[e.State]:
		return refusal.Window, fmt.Errorf("authz: waits for job %s (after_job, %s)", a.JobID, e.State)
	case e.State != "finished":
		return refusal.AfterJob, fmt.Errorf("authz: after_job %s ended %s", a.JobID, e.State)
	case e.Outcome == "nothing_to_do" || e.Outcome == "failed":
		return refusal.AfterJob, fmt.Errorf("authz: after_job %s finished with outcome %s", a.JobID, e.Outcome)
	}
	return refusal.OK, nil
}
