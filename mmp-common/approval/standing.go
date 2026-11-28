// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package approval

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"mmp/common/canon"
	"mmp/common/envelope"
	"mmp/common/payload"
	"mmp/common/policy"
	"mmp/common/refusal"
	"mmp/common/semantic"
	"mmp/common/standing"
)

// StandingRequest is a verified standing_approval request (LLD Server 7.6): the payload, each covered task's
// versions in the bundle, the approvers whose signatures are already collected, and the unsigned envelope to sign.
type StandingRequest struct {
	SA       payload.StandingApproval
	Digest   string
	Env      *envelope.Envelope // unsigned, the payload as received
	Tasks    [][]StandingVersion
	Given    []string // user IDs with a valid signature already
	Needed   int      // distinct approvers the policy needs (Common 4.3)
	Disallow []string // classes whose baseline doesn't allow standing approvals
}

// StandingVersion is one imported version of a covered task.
type StandingVersion struct {
	Digest string
	Task   *payload.Task
	Active bool
}

// standing verifies a standing_approval request: the envelope as an executor will (4.5, 5.10 and the semantic
// checks), every task it covers present in the bundle and signed by enough catalog signers of the current policy
// for its declared risk, listed digests among them, the constraints narrowing every covered version, the classes and
// window IDs in the verified baseline, and the validity not over. Signatures already given are verified and listed.
func (v *Verified) standing(installation string, bl *payload.Baseline, active map[string]bool, tasks map[string][]byte, now int64) error {
	b := v.Bundle
	o, code, err := envelope.Open(b.Standing, installation)
	if code != refusal.OK || o.Env.Type != "STANDING_APPROVAL" {
		return fail("standing approval: %s %v", code, err)
	}
	r := &StandingRequest{Digest: o.DigestString(), Needed: standing.Threshold(v.Policy)}
	if code, path, err := o.DecodeChecked(&r.SA); code != refusal.OK {
		return fail("standing approval: %s at %s: %v", code, path, err)
	}
	pv, _ := canon.Parse(o.PayloadBytes)
	if code, path := semantic.Check("STANDING_APPROVAL", pv); code != refusal.OK {
		return fail("standing approval: %s at %s", code, path)
	}
	if r.SA.StandingID != b.RequestID {
		return fail("request %s holds standing approval %s", b.RequestID, r.SA.StandingID)
	}
	if now > r.SA.ValidUntil {
		return fail("the standing approval expired at %s", fmtTime(r.SA.ValidUntil))
	}
	if bl == nil {
		return fail("no verified baseline")
	}
	for _, c := range r.SA.DeviceClasses {
		cb, ok := bl.Classes[c]
		if !ok {
			return fail("class %s isn't in the baseline", c)
		}
		if !cb.AllowStandingApprovals {
			r.Disallow = append(r.Disallow, c)
		}
	}
	for _, w := range r.SA.WindowIDs {
		found := false
		for _, cb := range bl.Classes {
			for _, x := range cb.MaintenanceWindows {
				found = found || x.ID == w
			}
		}
		if !found {
			return fail("window %s isn't a maintenance window of the baseline", w)
		}
	}
	byID := map[string][]StandingVersion{}
	digests := make([]string, 0, len(tasks))
	for d := range tasks {
		digests = append(digests, d)
	}
	sort.Strings(digests)
	for _, d := range digests {
		to, code, err := envelope.Open(tasks[d], installation)
		if code != refusal.OK {
			return fail("task %s: %v", d, err)
		}
		var t payload.Task
		if code, _, err := to.DecodeChecked(&t); code != refusal.OK {
			return fail("task %s: %v", d, err)
		}
		if n := int64(len(to.ValidKeys(policy.CatalogKeys(v.Policy)))); n < 1 || n < policy.CatalogThreshold(v.Policy, t.Risk) {
			return fail("task %s %s isn't signed by enough catalog signers for risk %s", t.TaskID, t.Version, t.Risk)
		}
		byID[t.TaskID] = append(byID[t.TaskID], StandingVersion{Digest: d, Task: &t, Active: active[d]})
	}
	for i, e := range r.SA.Tasks {
		vs := byID[e.TaskID]
		if len(vs) == 0 {
			return fail("tasks[%d]: no version of %s in the request", i, e.TaskID)
		}
		var cover []StandingVersion
		for _, x := range vs {
			if len(e.TaskDigests) > 0 && !slices.Contains(e.TaskDigests, x.Digest) {
				continue
			}
			if err := standing.Narrow(e.ParamConstraints, x.Task.Params); err != nil {
				return fail("tasks[%d] %s %s: %v", i, e.TaskID, x.Task.Version, err)
			}
			cover = append(cover, x)
		}
		for _, d := range e.TaskDigests {
			if !slices.ContainsFunc(vs, func(x StandingVersion) bool { return x.Digest == d }) {
				return fail("tasks[%d]: digest %s of %s isn't in the request", i, d, e.TaskID)
			}
		}
		r.Tasks = append(r.Tasks, cover)
	}
	if len(o.Env.Sigs) > 0 {
		sv, code, err := standing.Check(b.Standing, installation, v.Policy, nil)
		if code != refusal.OK {
			return fail("standing approval signatures: %s %v", code, err)
		}
		r.Given = sv.Users
		for _, e := range sv.Entries {
			if e.Code != refusal.OK {
				v.Warnings = append(v.Warnings, fmt.Sprintf("a signature by %s doesn't verify (%s); it doesn't count", e.KeyID, e.Code))
			}
		}
	}
	r.Env = &envelope.Envelope{Type: o.Env.Type, Ver: o.Env.Ver, InstallationID: o.Env.InstallationID, Payload: o.Env.Payload, Sigs: []envelope.Sig{}}
	v.Standing = r
	return nil
}

// BuildStanding returns the unsigned STANDING_APPROVAL envelope and its digest for userID, who must hold the
// standing role and not have signed it already.
func (v *Verified) BuildStanding(userID string) (*envelope.Envelope, string, error) {
	r := v.Standing
	if r == nil {
		return nil, "", fail("not a standing approval request")
	}
	if !v.HasRole(userID, "standing") {
		return nil, "", fail("you don't hold the standing role in POLICY %d", v.Policy.PolicyVersion)
	}
	if slices.Contains(r.Given, userID) {
		return nil, "", fail("you already signed this standing approval")
	}
	return r.Env, r.Digest, nil
}

// renderStanding is Render for a standing approval.
func (v *Verified) renderStanding(w *strings.Builder) {
	r := v.Standing
	sa := r.SA
	fmt.Fprintf(w, "\n!!! STANDING APPROVAL: jobs below run WITHOUT a further approval, up to %d per device per day, until %s !!!\n",
		sa.MaxJobsPerDevicePerDay, fmtTime(sa.ValidUntil))
	fmt.Fprintf(w, "\nPURPOSE  %s\n  standing_id %s\n  digest      %s\n  valid       %s .. %s\n", visible(sa.Purpose), sa.StandingID, r.Digest,
		fmtTime(sa.ValidFrom), fmtTime(sa.ValidUntil))
	if len(sa.DeviceClasses) > 0 {
		fmt.Fprintf(w, "  classes     %s\n", strings.Join(sa.DeviceClasses, ", "))
	}
	if len(sa.DeviceIDs) > 0 {
		fmt.Fprintf(w, "  devices     %s\n", strings.Join(sa.DeviceIDs, ", "))
	}
	if len(sa.WindowIDs) > 0 {
		fmt.Fprintf(w, "  windows     %s (the job must start inside one)\n", strings.Join(sa.WindowIDs, ", "))
	} else {
		w.WriteString("  windows     any maintenance window of the device's classes\n")
	}
	for _, c := range r.Disallow {
		fmt.Fprintf(w, "WARNING: the baseline doesn't allow standing approvals for class %s yet: devices refuse its jobs until it does\n", c)
	}
	for i, e := range sa.Tasks {
		fmt.Fprintf(w, "\nTASK %s", e.TaskID)
		if len(e.TaskDigests) == 0 {
			w.WriteString(" (every version, also ones imported later)")
		}
		w.WriteString("\n")
		for _, x := range r.Tasks[i] {
			act := ""
			if !x.Active {
				act = ", not in the active catalog"
			}
			fmt.Fprintf(w, "  %s %q risk %s%s\n    digest %s\n", x.Task.Version, x.Task.Name, x.Task.Risk, act, x.Digest)
		}
		if len(e.ParamConstraints) > 0 {
			pb, _ := canon.Marshal(e.ParamConstraints)
			fmt.Fprintf(w, "  parameter constraints %s\n", pb)
		} else {
			w.WriteString("  parameters: anything the task's specs allow\n")
		}
	}
	fmt.Fprintf(w, "\nSIGNATURES  %d of %d distinct approvers", len(r.Given), r.Needed)
	if len(r.Given) > 0 {
		names := make([]string, len(r.Given))
		for i, u := range r.Given {
			names[i] = v.name(u)
		}
		fmt.Fprintf(w, " (%s)", strings.Join(names, ", "))
	}
	w.WriteString("\n")
}
