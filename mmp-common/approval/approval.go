// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package approval is the request bundle between the server and mmp-approve (LLD Server 7.4, HLD 3.4.5 "approval
// integrity"): what the server sends, and what mmp-approve does with it before anyone touches an authenticator.
//
// The bundle carries the POLICY chain from version 1, the newest BASELINE and CATALOG, the TASKs, the targets'
// DEVICE_RECORDs and the JOBs (with their batch proofs), or for a device record the record payload to sign. Verify
// trusts none of it: it verifies the chain from the pinned trust root, the baseline and catalog under the current
// policy, every device record's approver signature, and runs the executor's own pipeline (authz.AuthorizeJob, with
// the approvals deferred) on every job against that verified state. It computes the job digests, or the batch root
// and count, itself (merkle.Build) and refuses a bundle whose claimed subject differs. Render shows the operation
// from the verified data only; Build makes the APPROVAL (or DEVICE_RECORD) whose object digest is the only
// challenge mmp-approve ever signs besides its own sign-in challenge (R215).
package approval

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"mmp/common/authz"
	"mmp/common/baseline"
	"mmp/common/canon"
	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/merkle"
	"mmp/common/payload"
	"mmp/common/policy"
	"mmp/common/refusal"
	"mmp/common/risk"
	"mmp/common/webauthn"
	"mmp/common/window"
)

// Format is the bundle format tag.
const Format = "mmp-approval-request/v1"

// Kinds of request.
const (
	KindJob          = "job"
	KindBatch        = "batch"
	KindDeviceRecord = "device_record"
	KindStanding     = "standing_approval"
)

// Bundle is a request bundle (GET /admin/v1/approval-requests/{id}).
type Bundle struct {
	Format         string            `json:"format"`
	Kind           string            `json:"kind"`
	RequestID      string            `json:"request_id"` // job_id, batch_id, or device_id for a record
	InstallationID string            `json:"installation_id"`
	Policies       []json.RawMessage `json:"policies"`
	Baseline       json.RawMessage   `json:"baseline,omitempty"`
	Catalog        json.RawMessage   `json:"catalog,omitempty"`
	Tasks          []json.RawMessage `json:"tasks,omitempty"`
	DeviceRecords  []json.RawMessage `json:"device_records,omitempty"`
	Jobs           []Job             `json:"jobs,omitempty"`
	Batch          *Batch            `json:"batch,omitempty"`
	OutsideWindow  bool              `json:"outside_window"`
	Approvals      []json.RawMessage `json:"approvals,omitempty"` // approvals already given for this subject
	Record         json.RawMessage   `json:"record,omitempty"`    // device_record: the DEVICE_RECORD payload to sign
	Standing       json.RawMessage   `json:"standing,omitempty"`  // standing_approval: the envelope with the signatures so far
	RequestedBy    string            `json:"requested_by,omitempty"`
}

// Job is one job with its batch proof (batch requests).
type Job struct {
	Job   json.RawMessage `json:"job"`
	Proof *merkle.Proof   `json:"proof,omitempty"`
}

// Batch is the sealed batch the server claims.
type Batch struct {
	BatchID string `json:"batch_id"`
	Root    string `json:"root"`
	Count   int    `json:"count"`
}

// VerifiedJob is a job after the executor's pipeline.
type VerifiedJob struct {
	Job      payload.Job
	Digest   string
	Task     *payload.Task
	Risk     risk.Level
	Need     string
	Params   map[string]any
	Classes  []string
	OSFamily string
	Window   JobWindow // N297
}

// JobWindow is a job against its device's maintenance windows as mmp-approve can see them (N297): the windows of
// the baseline for the device's classes (the device's SETTINGS may select fewer; the server checks those and refuses
// E_NO_WINDOW). Computed at Verify's now.
type JobWindow struct {
	Applies    bool  // change/privileged on classes that enforce windows, not outside-window
	Fits       bool  // an occurrence with the margin starts before not_after
	Start, End int64 // that occurrence, else the next one within max_advance_s (0: none)
	Margin     int64
}

// Verified is everything mmp-approve shows and signs, computed from verified data.
type Verified struct {
	Bundle    *Bundle
	Policy    *payload.Policy // current
	Jobs      []VerifiedJob
	Subject   payload.ApprovalSubject // job or batch
	Record    *payload.DeviceRecord   // device_record
	RecordEnv *envelope.Envelope      // device_record: unsigned envelope to sign
	Previous  *payload.DeviceRecord   // device_record: the record it replaces, if any
	Given     []authz.ApprovalUse     // approvals already given (verified)
	Warnings  []string
	Standing  *StandingRequest // standing_approval
}

func fail(f string, a ...any) error { return fmt.Errorf("approval request refused: "+f, a...) }

// Verify checks a bundle against the pinned trust root (installation and root key IDs as in trust.json) at time now.
func Verify(b *Bundle, installation string, pins []string, now int64) (*Verified, error) {
	if b.Format != Format {
		return nil, fail("format %q", b.Format)
	}
	if b.InstallationID != installation {
		return nil, fail("installation %s, pinned %s", b.InstallationID, installation)
	}
	if len(b.Policies) == 0 {
		return nil, fail("no POLICY chain")
	}
	var chain []*payload.Policy
	for i, raw := range b.Policies {
		var v *policy.Verified
		var code refusal.Code
		var err error
		if i == 0 {
			v, code, err = policy.VerifyFirst(raw, installation, pins)
		} else {
			v, code, err = policy.VerifyNext(chain[i-1], raw, installation)
		}
		if code != refusal.OK {
			return nil, fail("POLICY chain entry %d: %s: %v", i+1, code, err)
		}
		chain = append(chain, v.Policy)
	}
	pol := chain[len(chain)-1]
	out := &Verified{Bundle: b, Policy: pol}
	records := map[string]*payload.DeviceRecord{}
	for i, raw := range b.DeviceRecords {
		r, err := verifyRecord(raw, installation, chain)
		if err != nil {
			return nil, fail("device record %d: %v", i+1, err)
		}
		if old, ok := records[r.DeviceID]; !ok || r.RecordVersion > old.RecordVersion {
			records[r.DeviceID] = r
		}
	}
	switch b.Kind {
	case KindDeviceRecord:
		return out, out.record(installation, records)
	case KindJob, KindBatch, KindStanding:
	default:
		return nil, fail("kind %q", b.Kind)
	}
	var bl *payload.Baseline
	if len(b.Baseline) > 0 {
		o, code, err := envelope.Open(b.Baseline, installation)
		if code != refusal.OK || o.Env.Type != "BASELINE" {
			return nil, fail("baseline: %s %v", code, err)
		}
		// The device installed the baseline under the POLICY current then, which a later root rotation may have
		// replaced: accept it under the newest policy of the verified chain whose roots signed it (N166).
		signedUnder := 0
		for i := len(chain) - 1; i >= 0 && signedUnder == 0; i-- {
			if int64(len(o.ValidKeys(policy.RootKeys(chain[i])))) >= chain[i].Roots.Threshold {
				signedUnder = int(chain[i].PolicyVersion)
			}
		}
		if signedUnder == 0 {
			return nil, fail("baseline not signed by the trust root threshold of any verified POLICY")
		}
		if int64(signedUnder) != pol.PolicyVersion {
			out.Warnings = append(out.Warnings, fmt.Sprintf("the baseline is signed by the trust root of POLICY %d (installed before the current one)", signedUnder))
		}
		bl = new(payload.Baseline)
		if code, _, err := o.DecodeChecked(bl); code != refusal.OK {
			return nil, fail("baseline: %v", err)
		}
	}
	active := map[string]bool{}
	if len(b.Catalog) > 0 {
		o, code, err := envelope.Open(b.Catalog, installation)
		if code != refusal.OK || o.Env.Type != "CATALOG" {
			return nil, fail("catalog: %s %v", code, err)
		}
		if len(o.ValidKeys(policy.CatalogKeys(pol))) < 1 {
			return nil, fail("catalog not signed by a catalog signer")
		}
		var c payload.Catalog
		if code, _, err := o.DecodeChecked(&c); code != refusal.OK {
			return nil, fail("catalog: %v", err)
		}
		for _, d := range c.Active {
			active[d] = true
		}
	}
	tasks := map[string][]byte{}
	for _, raw := range b.Tasks {
		o, code, err := envelope.Open(raw, installation)
		if code != refusal.OK || o.Env.Type != "TASK" {
			return nil, fail("task: %s %v", code, err)
		}
		tasks[o.DigestString()] = raw
	}
	if b.Kind == KindStanding {
		return out, out.standing(installation, bl, active, tasks, now)
	}
	if len(b.Jobs) == 0 {
		return nil, fail("no jobs")
	}
	var leaves []merkle.Job
	for i, j := range b.Jobs {
		var head struct {
			DeviceID string `json:"device_id"`
		}
		o, code, err := envelope.Open(j.Job, installation)
		if code != refusal.OK {
			return nil, fail("job %d: %s %v", i+1, code, err)
		}
		if err := json.Unmarshal(o.PayloadBytes, &head); err != nil {
			return nil, fail("job %d: %v", i+1, err)
		}
		rec, ok := records[head.DeviceID]
		if !ok {
			return nil, fail("job %d: no verified device record for %s", i+1, head.DeviceID)
		}
		st := authz.State{InstallationID: installation, DeviceID: rec.DeviceID, OSFamily: rec.OSFamily, Classes: rec.Classes,
			Policy: pol, Baseline: bl,
			Task: func(d string) (authz.TaskEntry, bool) {
				raw, ok := tasks[d]
				return authz.TaskEntry{Envelope: raw, Active: active[d]}, ok
			},
			Journal:               func(string) (authz.JournalEntry, bool) { return authz.JournalEntry{}, false },
			RiskHistory:           func(string) risk.Level { return "" },
			ClientSecurityVersion: pol.MinClientSecurityVersion,
			CanRun:                func(*payload.Task) (refusal.Code, error) { return refusal.OK, nil },
		}
		d, code, err := authz.AuthorizeJob(authz.Intake, j.Job, authz.Auth{Deferred: true}, st, now)
		if code != refusal.OK {
			return nil, fail("job %d: the executor would refuse it: %s: %v", i+1, code, err)
		}
		if d.Job.Authorization.Mode != "approval" {
			return nil, fail("job %d: mode %s doesn't take an approval", i+1, d.Job.Authorization.Mode)
		}
		want := ""
		if b.Kind == KindBatch {
			want = b.Batch.BatchID
		}
		if d.Job.Authorization.BatchID != want {
			return nil, fail("job %d: batch_id %q, request %q", i+1, d.Job.Authorization.BatchID, want)
		}
		out.Jobs = append(out.Jobs, VerifiedJob{Job: d.Job, Digest: d.JobDigest, Task: d.Task, Risk: d.Risk, Need: d.Need, Params: d.Params,
			Classes: rec.Classes, OSFamily: rec.OSFamily, Window: jobWindow(bl, rec.Classes, d, b.OutsideWindow, now)})
		leaves = append(leaves, merkle.Job{ID: d.Job.JobID, Digest: d.JobDigest})
	}
	switch b.Kind {
	case KindJob:
		if len(out.Jobs) != 1 || b.Batch != nil {
			return nil, fail("a job request holds exactly one job and no batch")
		}
		if out.Jobs[0].Job.JobID != b.RequestID {
			return nil, fail("request %s holds job %s", b.RequestID, out.Jobs[0].Job.JobID)
		}
		out.Subject = payload.ApprovalSubject{JobDigest: out.Jobs[0].Digest}
	case KindBatch:
		if b.Batch == nil || b.Batch.BatchID != b.RequestID {
			return nil, fail("batch request without its batch")
		}
		mb, err := merkle.Build(leaves)
		if err != nil {
			return nil, fail("batch: %v", err)
		}
		if mb.Root != b.Batch.Root || len(leaves) != b.Batch.Count {
			return nil, fail("the server's batch root or count (%s, %d) is not the one computed from the jobs (%s, %d)",
				b.Batch.Root, b.Batch.Count, mb.Root, len(leaves))
		}
		out.Subject = payload.ApprovalSubject{BatchRoot: mb.Root, Count: int64(len(leaves))}
	}
	if err := out.given(installation); err != nil {
		return nil, err
	}
	return out, nil
}

// verifyRecord accepts a DEVICE_RECORD whose approver signature verifies under some policy of the verified chain:
// the executor installed it under the policy current then, which may since have dropped that approver.
func verifyRecord(raw []byte, installation string, chain []*payload.Policy) (*payload.DeviceRecord, error) {
	o, code, err := envelope.Open(raw, installation)
	if code != refusal.OK || o.Env.Type != "DEVICE_RECORD" {
		return nil, fmt.Errorf("%s %v", code, err)
	}
	var r payload.DeviceRecord
	if code, _, err := o.DecodeChecked(&r); code != refusal.OK {
		return nil, err
	}
	for i := len(chain) - 1; i >= 0; i-- {
		p := chain[i]
		if len(o.VerifyWebAuthn(p.Approvers, p.ApprovalRules.WebAuthn(), nil).ValidKeys) >= 1 {
			return &r, nil
		}
	}
	return nil, errors.New("no valid device_record approver signature under any verified POLICY")
}

func (v *Verified) record(installation string, records map[string]*payload.DeviceRecord) error {
	var r payload.DeviceRecord
	if err := canon.Decode(v.Bundle.Record, &r); err != nil {
		return fail("record: %v", err)
	}
	env, err := envelope.New("DEVICE_RECORD", 1, installation, r)
	if err != nil {
		return err
	}
	o, code, err := envelope.Open(mustJSON(env), installation)
	if code != refusal.OK {
		return fail("record: %v", err)
	}
	if code, path, err := o.DecodeChecked(new(payload.DeviceRecord)); code != refusal.OK {
		return fail("record: %s at %s: %v", code, path, err)
	}
	if r.DeviceID != v.Bundle.RequestID {
		return fail("request %s holds the record of %s", v.Bundle.RequestID, r.DeviceID)
	}
	if old, ok := records[r.DeviceID]; ok {
		if r.RecordVersion <= old.RecordVersion {
			return fail("record_version %d not above %d", r.RecordVersion, old.RecordVersion)
		}
		if old.ExecutorKey != r.ExecutorKey {
			v.Warnings = append(v.Warnings, "THE EXECUTOR KEY CHANGES: the device would be a different machine")
		}
		v.Previous = old
	}
	v.Record, v.RecordEnv = &r, env
	return nil
}

func mustJSON(e *envelope.Envelope) []byte { b, _ := e.JSON(); return b }

// given verifies the approvals already given for the subject (shown as "requested by …"); invalid ones are
// listed as warnings and ignored.
func (v *Verified) given(installation string) error {
	for i, raw := range v.Bundle.Approvals {
		var a payload.Approval
		o, code, err := envelope.Open(raw, installation)
		if code == refusal.OK {
			out := o.VerifyWebAuthn(v.Policy.Approvers, v.Policy.ApprovalRules.WebAuthn(), nil)
			code, err = out.Code, out.Err
			if code == refusal.OK {
				code, _, err = o.DecodeChecked(&a)
			}
			if code == refusal.OK && (a.Subject != v.Subject) {
				code, err = refusal.ApprovalInvalid, errors.New("another subject")
			}
			if code == refusal.OK {
				v.Given = append(v.Given, authz.ApprovalUse{ApprovalID: a.ApprovalID, Role: a.Role, UserID: a.UserID,
					KeyID: out.ValidKeys[0], ExpiresAt: a.ExpiresAt, Digest: o.DigestString()})
				continue
			}
		}
		v.Warnings = append(v.Warnings, fmt.Sprintf("given approval %d ignored: %s %v", i+1, code, err))
	}
	return nil
}

// ExpiresAt is the expiry Build uses: now + approval_max_age_s, at most 24 h (Common 5.9).
func (v *Verified) ExpiresAt(now int64) int64 {
	age := min(v.Policy.ApprovalRules.ApprovalMaxAgeS, 86400)
	if age <= 0 {
		age = 86400
	}
	return now + age
}

// Build makes the unsigned APPROVAL for role ("approve" or "request") by userID at now. It refuses when a job can't
// start before the approval expires (D31) and when the user isn't an approver with that role in the current policy.
func (v *Verified) Build(role, userID string, now int64) (*envelope.Envelope, string, error) {
	if v.Record != nil {
		return nil, "", errors.New("approval: a device record request is signed with BuildRecord")
	}
	if role != "approve" && role != "request" {
		return nil, "", fmt.Errorf("approval: role %q", role)
	}
	if !v.HasRole(userID, role) {
		return nil, "", fmt.Errorf("approval: user %s has no %s role in POLICY %d", userID, role, v.Policy.PolicyVersion)
	}
	exp := v.ExpiresAt(now)
	for _, j := range v.Jobs {
		if j.Job.NotBefore > exp {
			return nil, "", fmt.Errorf("approval: job %s can't start before the approval expires (D31); it needs a standing approval", j.Job.JobID)
		}
		if w := j.Window; w.Applies && !w.Fits {
			return nil, "", fmt.Errorf("approval: %s: job %s on device %s can't start in a maintenance window before %s (%s); cancel it and create it again",
				refusal.NoWindow, j.Job.JobID, j.Job.DeviceID, fmtTime(j.Job.NotAfter), w.next())
		}
	}
	a := payload.Approval{ApprovalID: ids.NewUUIDv7(), Role: role, Subject: v.Subject, UserID: userID, CreatedAt: now, ExpiresAt: exp}
	if role == "approve" && v.Bundle.OutsideWindow {
		t := true
		a.OutsideWindow = &t
	}
	env, err := envelope.New("APPROVAL", 1, v.Bundle.InstallationID, a)
	if err != nil {
		return nil, "", err
	}
	o, _, err := envelope.Open(mustJSON(env), v.Bundle.InstallationID)
	if err != nil {
		return nil, "", err
	}
	return env, o.DigestString(), nil
}

// BuildRecord returns the unsigned DEVICE_RECORD envelope and its digest.
func (v *Verified) BuildRecord(userID string) (*envelope.Envelope, string, error) {
	if v.Record == nil {
		return nil, "", errors.New("approval: not a device record request")
	}
	if !v.HasRole(userID, "device_record") {
		return nil, "", fmt.Errorf("approval: user %s has no device_record role in POLICY %d", userID, v.Policy.PolicyVersion)
	}
	o, _, err := envelope.Open(mustJSON(v.RecordEnv), v.Bundle.InstallationID)
	if err != nil {
		return nil, "", err
	}
	e := *v.RecordEnv
	e.Sigs = []envelope.Sig{}
	return &e, o.DigestString(), nil
}

// HasRole reports whether userID is an approver with role in the current policy.
func (v *Verified) HasRole(userID, role string) bool {
	return slices.ContainsFunc(v.Policy.Approvers, func(a webauthn.Approver) bool { return a.UserID == userID && slices.Contains(a.Roles, role) })
}

// Credentials returns the user's approver credential IDs (raw bytes) in the current policy.
func (v *Verified) Credentials(userID string) [][]byte {
	var out [][]byte
	for _, a := range v.Policy.Approvers {
		if a.UserID == userID {
			if b, err := webauthn.B64.DecodeString(a.CredentialID); err == nil {
				out = append(out, b)
			}
		}
	}
	return out
}

func (v *Verified) name(userID string) string {
	for _, a := range v.Policy.Approvers {
		if a.UserID == userID {
			return a.DisplayName
		}
	}
	return userID
}

func fmtTime(t int64) string { return time.Unix(t, 0).UTC().Format("2006-01-02 15:04 UTC") }

// Render is the human-readable request (LLD Common 6.5 "mmp-approve shows a batch"; HLD 3.4.5): from verified data
// only.
func (v *Verified) Render(now int64) string {
	var w strings.Builder
	p := v.Policy
	fmt.Fprintf(&w, "=== mmp-approve: %s %s ===\n", strings.ToUpper(strings.ReplaceAll(v.Bundle.Kind, "_", " ")), v.Bundle.RequestID)
	fmt.Fprintf(&w, "installation %s, verified under POLICY %d (%s mode", v.Bundle.InstallationID, p.PolicyVersion, p.Mode)
	if p.ApprovalRules.RequireDistinctApprover {
		w.WriteString(", requester and a different approver")
	}
	w.WriteString(")\n")
	for _, x := range v.Warnings {
		fmt.Fprintf(&w, "WARNING: %s\n", x)
	}
	if v.Standing != nil {
		v.renderStanding(&w)
		return w.String()
	}
	if v.Record != nil {
		r := v.Record
		fmt.Fprintf(&w, "\nDEVICE RECORD for %s, version %d\n  os_family     %s\n  classes       %s\n  executor key  %s (%s)\n  enrolled at   %s\n",
			r.DeviceID, r.RecordVersion, r.OSFamily, strings.Join(r.Classes, ", "), r.ExecutorKey.KeyID, r.ExecutorKey.Alg, fmtTime(r.EnrolledAt))
		if v.Previous != nil {
			fmt.Fprintf(&w, "  replaces version %d with classes %s\n", v.Previous.RecordVersion, strings.Join(v.Previous.Classes, ", "))
		}
		w.WriteString("\nSigning binds this executor key to these authorization classes; approvals and baselines refer to them.\n")
		return w.String()
	}
	if v.Bundle.OutsideWindow {
		w.WriteString("\n!!! RUNS OUTSIDE MAINTENANCE WINDOW: the approval will carry outside_window = true !!!\n")
	}
	// One block per task: a batch may hold two tasks per device (N222: wua.install, then system.reboot).
	var firsts []VerifiedJob
	perTask := map[string]int{}
	for _, j := range v.Jobs {
		if perTask[j.Job.TaskDigest] == 0 {
			firsts = append(firsts, j)
		}
		perTask[j.Job.TaskDigest]++
	}
	for _, j0 := range firsts {
		t := j0.Task
		fmt.Fprintf(&w, "\nTASK %s %s %q, effective risk %s (needs %s)\n", t.TaskID, t.Version, t.Name, j0.Risk, j0.Need)
		fmt.Fprintf(&w, "  digest %s\n  %s\n", j0.Job.TaskDigest, t.Description)
		if len(firsts) > 1 {
			fmt.Fprintf(&w, "  %d job(s) of this task\n", perTask[j0.Job.TaskDigest])
		}
	}
	if len(firsts) > 1 {
		w.WriteString("\n!!! THIS BATCH RUNS MORE THAN ONE TASK: one approval covers every job below !!!\n")
	}
	if v.Bundle.Kind == KindBatch {
		fmt.Fprintf(&w, "\nBATCH of %d jobs, root %s (computed here)\n", v.Subject.Count, v.Subject.BatchRoot)
		classes := map[string]int{}
		for _, j := range v.Jobs {
			classes[strings.Join(j.Classes, ",")]++
		}
		keys := make([]string, 0, len(classes))
		for k := range classes {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&w, "  %d device(s) in classes %s\n", classes[k], k)
		}
	}
	w.WriteString("\nJOBS\n")
	exp := v.ExpiresAt(now)
	for _, j := range v.Jobs {
		pb, _ := canon.Marshal(j.Params)
		fmt.Fprintf(&w, "  device %s (%s, classes %s)\n    job %s  task %s  params %s\n    window %s .. %s\n",
			j.Job.DeviceID, j.OSFamily, strings.Join(j.Classes, ","), j.Job.JobID, j.Task.TaskID, pb, fmtTime(j.Job.NotBefore), fmtTime(j.Job.NotAfter))
		if j.Job.NotAfter > exp {
			fmt.Fprintf(&w, "    note: the window ends after the approval expires (%s); a start after that is refused (D31)\n", fmtTime(exp))
		}
		switch jw := j.Window; {
		case !jw.Applies:
		case jw.Fits:
			fmt.Fprintf(&w, "    maintenance window %s .. %s (start margin %d s; from the BASELINE windows of its classes: its SETTINGS may select fewer, the server checks those)\n",
				fmtTime(jw.Start), fmtTime(jw.End), max(jw.Margin, 60))
		default:
			fmt.Fprintf(&w, "    !!! NO MAINTENANCE WINDOW before not_after (start margin %d s): %s; signing is refused (E_NO_WINDOW) !!!\n", max(jw.Margin, 60), jw.next())
		}
	}
	if len(v.Given) > 0 {
		w.WriteString("\nALREADY GIVEN\n")
		for _, g := range v.Given {
			fmt.Fprintf(&w, "  %s by %s (%s), expires %s\n", g.Role, v.name(g.UserID), g.KeyID, fmtTime(g.ExpiresAt))
		}
	}
	for _, j0 := range firsts {
		if t := j0.Task; t.Kind == "script" {
			fmt.Fprintf(&w, "\nSCRIPT %s (%s, run_as %s, network %s, reboot %s, timeout %ds)\n", t.TaskID, t.Interpreter, t.RunAs, t.Network, t.Reboot, t.TimeoutS)
			for i, l := range strings.Split(strings.TrimSuffix(t.Body, "\n"), "\n") {
				fmt.Fprintf(&w, "%4d | %s\n", i+1, visible(l))
			}
		}
	}
	return w.String()
}

func visible(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\t' || (r >= 0x20 && r != 0x7f && !(r >= 0x200b && r <= 0x200f) && !(r >= 0x202a && r <= 0x202e) && !(r >= 0x2066 && r <= 0x2069) && r != 0xfeff) {
			b.WriteRune(r)
		} else {
			fmt.Fprintf(&b, "\\u{%04X}", r)
		}
	}
	return b.String()
}

func (w JobWindow) next() string {
	if w.Start == 0 {
		return "no window opens within max_advance_s"
	}
	return "the next window opens " + fmtTime(w.Start)
}

// jobWindow is the N297 check of one verified job against the baseline windows of its device's classes.
func jobWindow(bl *payload.Baseline, classes []string, d *authz.Decision, outside bool, now int64) JobWindow {
	lim := baseline.Effective(bl, classes)
	if bl == nil || outside || d.Risk == risk.ReadOnly || !lim.EnforceWindows {
		return JobWindow{Fits: true}
	}
	key := d.Task.Action
	if key == "" {
		key = d.Task.Kind
	}
	ws := baseline.Windows(bl, classes, baseline.AllWindowIDs(bl, classes))
	jw := JobWindow{Applies: true, Margin: baseline.StartMargin(bl, classes, nil, key)}
	if s, e, err := window.Fits(ws, now, d.Job.NotBefore, d.Job.NotAfter, jw.Margin); err == nil {
		jw.Fits, jw.Start, jw.End = true, s, e
	} else if s, e, err := window.Next(ws, max(now, d.Job.NotBefore), jw.Margin, lim.MaxAdvanceS); err == nil {
		jw.Start, jw.End = s, e
	}
	return jw
}
