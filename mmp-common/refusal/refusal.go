// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package refusal holds the refusal codes (LLD Common 12).
package refusal

import "regexp"

type Code string

const (
	OK               Code = ""
	Envelope         Code = "E_ENVELOPE"
	NonCanonical     Code = "E_NONCANONICAL"
	Schema           Code = "E_SCHEMA"
	TooLarge         Code = "E_TOO_LARGE"
	Installation     Code = "E_INSTALLATION"
	Device           Code = "E_DEVICE"
	SigJob           Code = "E_SIG_JOB"
	SigThreshold     Code = "E_SIG_THRESHOLD"
	CatalogSig       Code = "E_CATALOG_SIG"
	VersionRollback  Code = "E_VERSION_ROLLBACK"
	RevocationGap    Code = "E_REVOCATION_GAP"
	RevocationFork   Code = "E_REVOCATION_FORK" // N28: prev_digest doesn't link to the held head
	StalePolicy      Code = "E_STALE_POLICY"
	TaskInvalid      Code = "E_TASK_INVALID"
	Replay           Code = "E_REPLAY"
	Expired          Code = "E_EXPIRED"
	NotYet           Code = "E_NOT_YET"
	Clock            Code = "E_CLOCK"
	Artifact         Code = "E_ARTIFACT"
	Isolation        Code = "E_ISOLATION"
	RepoStale        Code = "E_REPO_STALE"
	DowngradeUnacked Code = "E_DOWNGRADE_UNACKED"

	ApprovalMissing        Code = "E_APPROVAL_MISSING"
	ApprovalInvalid        Code = "E_APPROVAL_INVALID"
	ApprovalOrigin         Code = "E_APPROVAL_ORIGIN"
	ApprovalExpired        Code = "E_APPROVAL_EXPIRED"
	ApprovalNotDeviceBound Code = "E_APPROVAL_NOT_DEVICE_BOUND"
	SameApprover           Code = "E_SAME_APPROVER"

	// Added for slice 1 (20 Nov): the rest of the Common 12 table, needed by the executor's job pipeline (Common 8).
	UpdateFailedState  Code = "E_UPDATE_FAILED_STATE"
	TaskUnknown        Code = "E_TASK_UNKNOWN"
	TaskRevoked        Code = "E_TASK_REVOKED"
	TaskExpired        Code = "E_TASK_EXPIRED"
	OS                 Code = "E_OS"
	StandingNoMatch    Code = "E_STANDING_NOMATCH"
	StandingExpired    Code = "E_STANDING_EXPIRED"
	StandingQuota      Code = "E_STANDING_QUOTA"
	StandingDisallowed Code = "E_STANDING_DISALLOWED"
	Baseline           Code = "E_BASELINE"
	Window             Code = "E_WINDOW"
	Params             Code = "E_PARAMS"
	Index              Code = "E_INDEX"
	StaleIndex         Code = "E_STALE_INDEX"
	HashMismatch       Code = "E_HASH_MISMATCH"
	NotAnUpgrade       Code = "E_NOT_AN_UPGRADE"
	StartMargin        Code = "E_START_MARGIN"

	// Slice 12 (26 Nov). AfterJob: the job named in JOB.after_job ended in another state than finished (or, for a
	// wua.install, with outcome nothing_to_do or failed), or its digest differs (N232). NoWindow: the server refuses
	// to create or approve a change/privileged job when no maintenance window of its device opens with the start
	// margin before not_after (N297); executors never send it.
	AfterJob Code = "E_AFTER_JOB"
	NoWindow Code = "E_NO_WINDOW"
)

// All lists every refusal code of Common 12 in the order of its table.
var All = []Code{
	Envelope, NonCanonical, Schema, TooLarge, Installation, Device, SigJob, SigThreshold, CatalogSig, VersionRollback,
	RevocationGap, RevocationFork, StalePolicy, UpdateFailedState, DowngradeUnacked, TaskUnknown, TaskRevoked, TaskExpired,
	TaskInvalid, OS, ApprovalMissing, ApprovalInvalid, ApprovalOrigin, ApprovalExpired, ApprovalNotDeviceBound,
	SameApprover, StandingNoMatch, StandingExpired, StandingQuota, StandingDisallowed, Baseline, Window, Expired, NotYet,
	Clock, Replay, Params, Artifact, Isolation, RepoStale, Index, StaleIndex, HashMismatch, NotAnUpgrade, StartMargin,
	AfterJob, NoWindow,
}

var pattern = regexp.MustCompile(`^E_[A-Z_]+$`) // RESULT.refusal_code (Common 5.13)

// Known reports whether c is one of the codes of Common 12.
func Known(c Code) bool {
	for _, k := range All {
		if k == c {
			return true
		}
	}
	return false
}

// WellFormed reports whether c has the form RESULT.refusal_code requires.
func WellFormed(c Code) bool { return pattern.MatchString(string(c)) }
