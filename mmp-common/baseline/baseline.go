// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package baseline combines the class baselines of a device (LLD Common 5.2): a device with several classes uses
// the most restrictive combination. Slice 1 covers the booleans and the time limits that the job pipeline (Common 8
// steps 5, 6) needs. Window intersection and evaluation (step 6a) and baseline.ValidateSettings (5.11) come with
// the scheduler and SETTINGS (slice 3).
package baseline

import "mmp/common/payload"

// Limits is the effective baseline of a device.
type Limits struct {
	// Known: every class of the device is in the baseline. A device with a class that is missing runs only
	// read-only tasks (5.2).
	Known bool
	// Any: at least one class is in the baseline; the limits below come from those classes only.
	Any                       bool
	EnforceWindows            bool  // OR
	ApprovalRequiredForChange bool  // OR
	AllowStandingApprovals    bool  // AND
	MaxAdvanceS               int64 // minimum
	MaxValidityDefault        int64 // minimum
	MaxValidityPrivileged     int64 // minimum
	// slice 3: maintenance and reboot windows (intersection), start_margin_s (maximum), collector limits, buffer.
}

// Effective combines the classes' baselines. b may be nil (no BASELINE held): nothing is known.
func Effective(b *payload.Baseline, classes []string) Limits {
	l := Limits{Known: b != nil && len(classes) > 0, AllowStandingApprovals: true}
	if b == nil {
		l.AllowStandingApprovals = false
		return l
	}
	for _, c := range classes {
		cb, ok := b.Classes[c]
		if !ok {
			l.Known = false
			continue
		}
		if !l.Any {
			l.Any = true
			l.MaxAdvanceS, l.MaxValidityDefault, l.MaxValidityPrivileged = cb.MaxAdvanceS, cb.MaxValidityS.Default, cb.MaxValidityS.Privileged
		}
		l.EnforceWindows = l.EnforceWindows || cb.EnforceWindows
		l.ApprovalRequiredForChange = l.ApprovalRequiredForChange || cb.ApprovalRequiredForChange
		l.AllowStandingApprovals = l.AllowStandingApprovals && cb.AllowStandingApprovals
		l.MaxAdvanceS = min(l.MaxAdvanceS, cb.MaxAdvanceS)
		l.MaxValidityDefault = min(l.MaxValidityDefault, cb.MaxValidityS.Default)
		l.MaxValidityPrivileged = min(l.MaxValidityPrivileged, cb.MaxValidityS.Privileged)
	}
	if !l.Any {
		l.AllowStandingApprovals = false
	}
	return l
}

// MaxValidity is the longest job window (not_after − not_before) allowed for a task of the given effective risk.
func (l Limits) MaxValidity(risk string) int64 {
	if risk == "privileged" {
		return l.MaxValidityPrivileged
	}
	return l.MaxValidityDefault
}
