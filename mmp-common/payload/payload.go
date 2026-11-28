// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package payload holds Go structs for the payload types that slice 1 builds and reads (LLD Common 5): POLICY,
// BASELINE, DEVICE_RECORD, TASK, CATALOG, JOB, RESULT and STATUS. The structs only carry data; package schema is the
// normative check. Every struct names every member its schema allows, so canon.DecodeValue (exact member check) can
// decode any schema-valid payload. Members that slice 1 doesn't interpret are kept as untyped values (any).
//
// Marshal with canon.Marshal. Required members have no omitempty; optional ones are pointers or omitempty, so a
// struct filled as the schema says marshals to a schema-valid payload (payload_test.go checks each type).
package payload

import (
	"encoding/json"
	"mmp/common/webauthn"
)

// ---- 5.1 POLICY

type Policy struct {
	PolicyVersion            int64               `json:"policy_version"`
	CreatedAt                int64               `json:"created_at"`
	Mode                     string              `json:"mode"`
	Roots                    Roots               `json:"roots"`
	CatalogSigners           []CatalogSigner     `json:"catalog_signers"`
	CatalogThresholds        map[string]int64    `json:"catalog_thresholds"`
	ServerJobKeys            []JobKey            `json:"server_job_keys"`
	ServerTLSCAs             []TLSCA             `json:"server_tls_cas"`
	MinJobPolicyVersion      int64               `json:"min_job_policy_version"`
	DeviceCAs                []string            `json:"device_cas"`
	Approvers                []webauthn.Approver `json:"approvers"`
	ApprovalRules            ApprovalRules       `json:"approval_rules"`
	RiskFloors               []RiskFloor         `json:"risk_floors,omitempty"`
	RiskExceptions           []RiskException     `json:"risk_exceptions,omitempty"`
	MinCatalogGeneration     int64               `json:"min_catalog_generation"`
	MinClientSecurityVersion int64               `json:"min_client_security_version"`
	Time                     PolicyTime          `json:"time"`
	DowngradeAck             *bool               `json:"downgrade_ack,omitempty"`
	CheckpointAnchor         *CheckpointAnchor   `json:"checkpoint_anchor,omitempty"` // N31, HLD R184
}

type Roots struct {
	Threshold int64     `json:"threshold"`
	Keys      []RootKey `json:"keys"`
}

type RootKey struct {
	KeyID string `json:"key_id"`
	Pub   string `json:"pub"`
}

type CatalogSigner struct {
	KeyID string `json:"key_id"`
	Pub   string `json:"pub"`
	Name  string `json:"name"`
}

type JobKey struct {
	KeyID     string `json:"key_id"`
	Alg       string `json:"alg"`
	Pub       string `json:"pub"`
	NotBefore int64  `json:"not_before"`
	NotAfter  int64  `json:"not_after"`
}

type TLSCA struct {
	SPKISHA256 string `json:"spki_sha256"`
	Cert       string `json:"cert"` // base64url DER
}

type ApprovalRules struct {
	RPID                    string              `json:"rp_id"`
	Origins                 map[string][]string `json:"origins"` // browser, client
	Allowed                 map[string][]string `json:"allowed"` // job, batch, standing_approval, device_record
	RequireDistinctApprover bool                `json:"require_distinct_approver"`
	RequireDeviceBound      bool                `json:"require_device_bound"`
	AllowedAAGUIDs          []string            `json:"allowed_aaguids"`
	ApprovalMaxAgeS         int64               `json:"approval_max_age_s"`
}

// WebAuthn returns the part of the rules that assertion verification needs (Common 6.2).
func (r ApprovalRules) WebAuthn() webauthn.Rules {
	return webauthn.Rules{RPID: r.RPID, Origins: r.Origins, Allowed: r.Allowed, RequireDeviceBound: r.RequireDeviceBound}
}

type RiskFloor struct {
	TaskID  string `json:"task_id"`
	MinRisk string `json:"min_risk"`
}

type RiskException struct {
	TaskID     string `json:"task_id"`
	TaskDigest string `json:"task_digest"`
	Risk       string `json:"risk"`
}

type PolicyTime struct {
	ToleranceS int64 `json:"tolerance_s"`
}

// ---- 5.2 BASELINE

type Baseline struct {
	BaselineVersion int64                    `json:"baseline_version"`
	CreatedAt       int64                    `json:"created_at"`
	Classes         map[string]ClassBaseline `json:"classes"`
}

type ClassBaseline struct {
	MaintenanceWindows        []Window            `json:"maintenance_windows"`
	RebootWindows             []Window            `json:"reboot_windows"`
	EnforceWindows            bool                `json:"enforce_windows"`
	ApprovalRequiredForChange bool                `json:"approval_required_for_change"`
	AllowStandingApprovals    bool                `json:"allow_standing_approvals"`
	MaxAdvanceS               int64               `json:"max_advance_s"`
	MaxValidityS              MaxValidity         `json:"max_validity_s"`
	CollectorLimits           map[string]Interval `json:"collector_limits"`
	Buffer                    Buffer              `json:"buffer"`
	AllowedLogFilterSets      []string            `json:"allowed_log_filter_sets,omitempty"`
	AllowedUpdateSources      []string            `json:"allowed_update_sources"`
	StartMarginS              map[string]int64    `json:"start_margin_s"`
	WingetIndexMaxAgeS        *int64              `json:"winget_index_max_age_s,omitempty"`
}

type Window struct {
	ID    string   `json:"id"`
	Days  []string `json:"days"`
	Start string   `json:"start"`
	End   string   `json:"end"`
	TZ    string   `json:"tz"`
}

type MaxValidity struct {
	Default    int64 `json:"default"`
	Privileged int64 `json:"privileged"`
}

type Interval struct {
	MinIntervalS int64 `json:"min_interval_s"`
	MaxIntervalS int64 `json:"max_interval_s"`
}

type Buffer struct {
	MaxBytes int64 `json:"max_bytes"`
	MaxAgeS  int64 `json:"max_age_s"`
}

// ---- 5.3 DEVICE_RECORD

type DeviceRecord struct {
	DeviceID      string      `json:"device_id"`
	RecordVersion int64       `json:"record_version"`
	Classes       []string    `json:"classes"`
	ExecutorKey   ExecutorKey `json:"executor_key"`
	OSFamily      string      `json:"os_family"`
	EnrolledAt    int64       `json:"enrolled_at"`
}

type ExecutorKey struct {
	KeyID string `json:"key_id"`
	Alg   string `json:"alg"`
	Pub   string `json:"pub"`
}

// ---- 5.4 TASK

type Task struct {
	TaskID       string               `json:"task_id"`
	Version      string               `json:"version"`
	Name         string               `json:"name"`
	Description  string               `json:"description,omitempty"`
	OS           []TaskOS             `json:"os"`
	Kind         string               `json:"kind"`
	Action       string               `json:"action,omitempty"`
	Interpreter  string               `json:"interpreter,omitempty"`
	Body         string               `json:"body,omitempty"`
	RunAs        string               `json:"run_as,omitempty"`
	Sandbox      map[string]any       `json:"sandbox,omitempty"` // slice 3: restricted root profile (Common 7.2)
	Params       map[string]ParamSpec `json:"params"`
	Risk         string               `json:"risk"`
	Reboot       string               `json:"reboot"`
	Network      string               `json:"network"`
	Artifact     *ArtifactSpec        `json:"artifact,omitempty"` // 5.4.2
	TimeoutS     int64                `json:"timeout_s"`
	Output       TaskOutput           `json:"output"`
	Idempotent   bool                 `json:"idempotent"`
	ExpiresAt    *int64               `json:"expires_at,omitempty"`
	ClientTarget *ClientTarget        `json:"client_target,omitempty"` // client.update (D24)
}

// ArtifactSpec is a TASK's artifact (Common 5.4.2). Identity is kept generic: sha256 {type, value} is what slice 7
// uses (client.update); authenticode and winget-index come later.
type ArtifactSpec struct {
	Origins         []string       `json:"origins"`
	RedirectOrigins []string       `json:"redirect_origins,omitempty"`
	Identity        map[string]any `json:"identity"`
}

// ClientTarget is client.update's target (Common 5.4, D24).
type ClientTarget struct {
	Version         string `json:"version"`
	SecurityVersion int64  `json:"security_version"`
}

type TaskOS struct {
	Family     string `json:"family"`
	MinVersion string `json:"min_version"`
}

type TaskOutput struct {
	Format string `json:"format"`
}

// ParamSpec is a parameter spec (Common 5.4.1). After canon.DecodeValue a numeric Default is a json.Number; code that
// evaluates defaults reads them from the parsed tree instead (package authz).
type ParamSpec struct {
	Type     string     `json:"type"`
	Pattern  *string    `json:"pattern,omitempty"`
	Enum     []string   `json:"enum,omitempty"`
	MaxLen   *int64     `json:"max_len,omitempty"`
	Min      *int64     `json:"min,omitempty"`
	Max      *int64     `json:"max,omitempty"`
	Items    *ItemsSpec `json:"items,omitempty"`
	MaxItems *int64     `json:"max_items,omitempty"`
	Required *bool      `json:"required,omitempty"`
	Default  any        `json:"default,omitempty"`
}

type ItemsSpec struct {
	Type    string   `json:"type"`
	Pattern *string  `json:"pattern,omitempty"`
	Enum    []string `json:"enum,omitempty"`
	MaxLen  int64    `json:"max_len"`
}

// ---- 5.6 CATALOG

type Catalog struct {
	Generation int64    `json:"generation"`
	CreatedAt  int64    `json:"created_at"`
	Active     []string `json:"active"`
}

// ---- 5.9 APPROVAL

// Approval is an APPROVAL payload: a request or an approval of one job (subject job_digest) or a batch (subject
// batch_root and count).
type Approval struct {
	ApprovalID    string          `json:"approval_id"`
	Role          string          `json:"role"`
	Subject       ApprovalSubject `json:"subject"`
	UserID        string          `json:"user_id"`
	CreatedAt     int64           `json:"created_at"`
	ExpiresAt     int64           `json:"expires_at"`
	OutsideWindow *bool           `json:"outside_window,omitempty"`
}

// ApprovalSubject is exactly one of {job_digest} or {batch_root, count}.
type ApprovalSubject struct {
	JobDigest string `json:"job_digest,omitempty"`
	BatchRoot string `json:"batch_root,omitempty"`
	Count     int64  `json:"count,omitempty"`
}

// ---- 5.13 LOGBATCH

// LogBatch is a LOGBATCH payload (Common 5.13): collected entries of one device, with its own seq.
type LogBatch struct {
	DeviceID     string     `json:"device_id"`
	Seq          int64      `json:"seq"`
	FilterSet    string     `json:"filter_set"`
	Entries      []LogEntry `json:"entries"`
	DroppedCount int64      `json:"dropped_count"` // entries the outbox cap dropped (LLD Client 5.6)
	Dropped      int64      `json:"dropped"`       // entries dropped at the daily cap since the previous batch (10.3)
}

// LogEntry is one log entry; level is mapped from the native level (schema.LogLevel), fields at most 32 strings.
type LogEntry struct {
	TS      int64             `json:"ts"`
	Source  string            `json:"source"`
	Level   string            `json:"level"`
	Message string            `json:"message"`
	Fields  map[string]string `json:"fields"`
}

// LogFilters is the body of a log_filters CONFIG_ITEM (LLD Client 9.1).
type LogFilters struct {
	Linux *struct {
		Journald []JournaldRule `json:"journald"`
	} `json:"linux,omitempty"`
	Windows *struct {
		Eventlog []EventlogRule `json:"eventlog"`
	} `json:"windows,omitempty"`
	Exclude []struct {
		MessageRegex string `json:"message_regex"`
	} `json:"exclude,omitempty"`
	Redact []struct {
		Pattern string `json:"pattern"`
		Replace string `json:"replace"`
	} `json:"redact,omitempty"`
	MaxEntryBytes int64  `json:"max_entry_bytes"`
	DailyCapBytes int64  `json:"daily_cap_bytes"`
	OnCap         string `json:"on_cap"` // errors_only or stop
}

// JournaldRule selects journald entries with priority <= PriorityMax, of the units when listed (one * allowed).
type JournaldRule struct {
	Units       []string `json:"units,omitempty"`
	PriorityMax int64    `json:"priority_max"`
}

// EventlogRule selects a channel's events: level 1..LevelMax (0, LogAlways, counts as 4) and/or the event IDs.
type EventlogRule struct {
	Channel  string  `json:"channel"`
	LevelMax *int64  `json:"level_max,omitempty"`
	EventIDs []int64 `json:"event_ids,omitempty"`
}

// ---- 5.10 STANDING_APPROVAL

// StandingApproval is a STANDING_APPROVAL payload (Common 5.10): approvers' standing permission for jobs of the
// listed tasks on the listed classes/devices, with narrowing parameter constraints, windows and a daily quota.
type StandingApproval struct {
	StandingID             string         `json:"standing_id"`
	ValidFrom              int64          `json:"valid_from"`
	ValidUntil             int64          `json:"valid_until"`
	Tasks                  []StandingTask `json:"tasks"`
	DeviceClasses          []string       `json:"device_classes,omitempty"`
	DeviceIDs              []string       `json:"device_ids,omitempty"`
	WindowIDs              []string       `json:"window_ids,omitempty"`
	MaxJobsPerDevicePerDay int64          `json:"max_jobs_per_device_per_day"`
	Purpose                string         `json:"purpose"`
}

// StandingTask is one task a standing approval covers: any version of task_id, or only the listed digests.
type StandingTask struct {
	TaskID           string                `json:"task_id"`
	TaskDigests      []string              `json:"task_digests,omitempty"`
	ParamConstraints map[string]Constraint `json:"param_constraints,omitempty"`
}

// Constraint narrows one parameter's spec (N64): only these keys.
type Constraint struct {
	Enum     []string `json:"enum,omitempty"`
	Pattern  *string  `json:"pattern,omitempty"`
	Min      *int64   `json:"min,omitempty"`
	Max      *int64   `json:"max,omitempty"`
	MaxLen   *int64   `json:"max_len,omitempty"`
	MaxItems *int64   `json:"max_items,omitempty"`
}

// ---- 5.7 REVOCATION

// Revocation is an ordinary revocation or a checkpoint part. PrevDigest has no omitempty: an ordinary revocation
// carries it, null for seq 1 (N28). Marshal only ordinary revocations with this struct; a checkpoint part must not
// carry prev_digest (slice 5 builds parts).
type Revocation struct {
	RevocationSeq  int64     `json:"revocation_seq"`
	Items          []RevItem `json:"items"`
	Reason         string    `json:"reason"`
	PrevDigest     *string   `json:"prev_digest"`
	Checkpoint     bool      `json:"checkpoint,omitempty"`
	CheckpointSet  string    `json:"checkpoint_set,omitempty"`
	Part           int64     `json:"part,omitempty"`
	Parts          int64     `json:"parts,omitempty"`
	CheckpointBase *int64    `json:"checkpoint_base,omitempty"`
	HeadDigest     string    `json:"head_digest,omitempty"`
	Recovery       bool      `json:"recovery,omitempty"`
}

// CheckpointAnchor is a POLICY's checkpoint_anchor (Common 5.1, HLD R184): the checkpoint set signed in the same
// mmp-sign round as a POLICY that removes a catalog signer or trust root key.
type CheckpointAnchor struct {
	SetID      string   `json:"set_id"`
	Parts      []string `json:"parts"` // object digest of each part, in order
	LastSeq    int64    `json:"last_seq"`
	HeadDigest string   `json:"head_digest"`
}

// MarshalJSON leaves prev_digest out of a checkpoint part (Common 5.7: prev_digest is for ordinary revocations
// only, where it is present, null for seq 1).
func (r Revocation) MarshalJSON() ([]byte, error) {
	type plain Revocation
	if !r.Checkpoint {
		return json.Marshal(plain(r))
	}
	return json.Marshal(struct {
		plain
		PrevDigest *string `json:"prev_digest,omitempty"`
	}{plain: plain(r)})
}

// RevItem is one revoked item: kind task_digest, task_id, config_digest, standing_id or approver_key.
type RevItem struct {
	Kind string `json:"kind"`
	Ref  string `json:"ref"`
}

// String is the "kind:ref" form package revocation uses.
func (i RevItem) String() string { return i.Kind + ":" + i.Ref }

// ---- 5.8 JOB

type Job struct {
	JobID         string         `json:"job_id"`
	DeviceID      string         `json:"device_id"`
	TaskDigest    string         `json:"task_digest"`
	Params        map[string]any `json:"params"`
	IssuedAt      int64          `json:"issued_at"`
	NotBefore     int64          `json:"not_before"`
	NotAfter      int64          `json:"not_after"`
	PolicyVersion int64          `json:"policy_version"`
	Authorization Authorization  `json:"authorization"`
	ArtifactRef   any            `json:"artifact_ref,omitempty"` // winget, later slice
	// AfterJob (N232, slice 12): the executor starts this job only after that job of the same device finished (its
	// journal, Common 8 step 2c); otherwise it waits, or refuses with E_AFTER_JOB once that job ended any other way.
	AfterJob *AfterJob `json:"after_job,omitempty"`
}

// AfterJob names the job a job must follow: its ID and the object digest of its signed JOB.
type AfterJob struct {
	JobID     string `json:"job_id"`
	JobDigest string `json:"job_digest"`
}

type Authorization struct {
	Mode       string `json:"mode"`
	StandingID string `json:"standing_id,omitempty"`
	BatchID    string `json:"batch_id,omitempty"`
}

// ---- 5.13 RESULT, STATUS

type Boot struct {
	ID   string `json:"id"`
	Time int64  `json:"time"`
}

type Result struct {
	JobID           string       `json:"job_id"`
	RunID           string       `json:"run_id"`
	DeviceID        string       `json:"device_id"`
	TaskDigest      string       `json:"task_digest"`
	JobDigest       string       `json:"job_digest"`
	Boot            Boot         `json:"boot"`
	StartedBoot     *Boot        `json:"started_boot,omitempty"`
	State           string       `json:"state"`
	RefusalCode     string       `json:"refusal_code,omitempty"`
	ExitCode        *int64       `json:"exit_code,omitempty"`
	StartedAt       *int64       `json:"started_at,omitempty"`
	FinishedAt      *int64       `json:"finished_at,omitempty"`
	Stdout          string       `json:"stdout"`
	Stderr          string       `json:"stderr"`
	StdoutTruncated bool         `json:"stdout_truncated"`
	StderrTruncated bool         `json:"stderr_truncated"`
	OutputReduced   bool         `json:"output_reduced"`
	Structured      any          `json:"structured,omitempty"`
	StructuredError string       `json:"structured_error,omitempty"`
	Termination     string       `json:"termination,omitempty"`
	RebootRequired  *bool        `json:"reboot_required,omitempty"`
	OutputError     *OutputError `json:"output_error,omitempty"`
}

type OutputError struct {
	Stream string `json:"stream"`
	Reason string `json:"reason"`
}

// Final reports whether a RESULT state ends the run (everything but queued).
func Final(state string) bool { return state != "queued" }

type Status struct {
	DeviceID         string            `json:"device_id"`
	Seq              int64             `json:"seq"`
	ClientVersion    string            `json:"client_version"`
	ExecutorKey      StatusKey         `json:"executor_key"`
	Outbox           OutboxStats       `json:"outbox"`
	QueuedJobs       QueuedJobs        `json:"queued_jobs"`
	ExecutorTime     int64             `json:"executor_time"`
	TimeSync         TimeSync          `json:"time_sync"`
	Held             Held              `json:"held"`
	TimeHighWater    int64             `json:"time_high_water"`
	IsolationOK      bool              `json:"isolation_ok"`
	Boot             Boot              `json:"boot"`
	Warnings         []string          `json:"warnings"`
	IsolationReasons []string          `json:"isolation_reasons,omitempty"`
	CatalogMissing   int64             `json:"catalog_missing"`
	KeyStorage       string            `json:"key_storage"`
	IntakeRejected   []IntakeRejection `json:"intake_rejected,omitempty"` // N145
}

// IntakeRejection is a JOB the executor refused at intake authentication (Client 5.3 step 1, N145). It names no
// job_id: the job's payload wasn't authenticated.
type IntakeRejection struct {
	Digest string `json:"digest"`
	Code   string `json:"code"`
	At     int64  `json:"at"`
}

type StatusKey struct {
	KeyID string `json:"key_id"`
	Alg   string `json:"alg"`
}

type OutboxStats struct {
	Items       int64 `json:"items"`
	Bytes       int64 `json:"bytes"`
	DroppedLogs int64 `json:"dropped_logs"`
	Rejected    int64 `json:"rejected"`
}

type QueuedJobs struct {
	Count     int64    `json:"count"`
	IDs       []string `json:"ids"`
	Truncated bool     `json:"truncated"`
}

type TimeSync struct {
	Source       string `json:"source"`
	Synchronized bool   `json:"synchronized"`
}

// Held is the six versions the executor holds (STATUS.held, versions op).
type Held struct {
	Policy     int64 `json:"policy"`
	Baseline   int64 `json:"baseline"`
	Record     int64 `json:"record"`
	Catalog    int64 `json:"catalog"`
	Revocation int64 `json:"revocation"`
	Settings   int64 `json:"settings"`
}

// ---- 5.13 HEALTH and INVENTORY (R164, R165): the members the slice-4 collectors send

// Health is a HEALTH payload: health.collect's sample (5.14) with device_id and seq.
type Health struct {
	DeviceID    string          `json:"device_id"`
	Seq         int64           `json:"seq"`
	CollectedAt int64           `json:"collected_at"`
	Boot        Boot            `json:"boot"`
	Load        *Load           `json:"load,omitempty"`
	CPUPercent  *int64          `json:"cpu_percent,omitempty"`
	Memory      Memory          `json:"memory"`
	Disks       []Disk          `json:"disks"`
	UptimeS     int64           `json:"uptime_s"`
	Services    []ServiceActive `json:"services"`
	TimeSync    TimeSync        `json:"time_sync"`
}

type Load struct {
	X100_1m  int64 `json:"x100_1m"`
	X100_5m  int64 `json:"x100_5m"`
	X100_15m int64 `json:"x100_15m"`
}

type Memory struct {
	TotalBytes     int64 `json:"total_bytes"`
	AvailableBytes int64 `json:"available_bytes"`
}

type Disk struct {
	Mount      string `json:"mount"`
	TotalBytes int64  `json:"total_bytes"`
	FreeBytes  int64  `json:"free_bytes"`
}

type ServiceActive struct {
	Name   string `json:"name"`
	Active bool   `json:"active"`
}

// Inventory is an INVENTORY payload. Sections holds only what the collector sends; each is optional (5.13).
type Inventory struct {
	DeviceID    string         `json:"device_id"`
	Seq         int64          `json:"seq"`
	Kind        string         `json:"kind"`
	BaseSeq     *int64         `json:"base_seq,omitempty"`
	CollectedAt int64          `json:"collected_at"`
	Boot        Boot           `json:"boot"`
	Sections    map[string]any `json:"sections"`
}

// ---- 5.11 SETTINGS (signed by the server job key)

type Settings struct {
	DeviceID             string           `json:"device_id"`
	SettingsVersion      int64            `json:"settings_version"`
	IssuedAt             int64            `json:"issued_at"`
	MaintenanceWindowIDs []string         `json:"maintenance_window_ids"`
	Reboot               *RebootSettings  `json:"reboot,omitempty"`
	Collectors           map[string]int64 `json:"collectors"`
	ScanIntervalS        int64            `json:"scan_interval_s"`
	Buffer               Buffer           `json:"buffer"`
	LogFilterSet         string           `json:"log_filter_set"`
	UpdateSource         string           `json:"update_source,omitempty"`
	StartMarginS         map[string]int64 `json:"start_margin_s,omitempty"`
}

// ---- 5.12 CANCEL (signed by the server job key): removes jobs that haven't started (R136, R148)

type Cancel struct {
	DeviceID string   `json:"device_id"`
	JobIDs   []string `json:"job_ids"`
	IssuedAt int64    `json:"issued_at"`
}

type RebootSettings struct {
	WarnS            int64    `json:"warn_s"`
	PostponeMax      int64    `json:"postpone_max"`
	RequiredServices []string `json:"required_services"`
	CheckinTimeoutS  int64    `json:"checkin_timeout_s"`
}

// ---- 5.5 CONFIG_ITEM (catalog-signed; bodies LLD Client 9)

type ConfigItem struct {
	ItemID  string          `json:"item_id"`
	Version string          `json:"version"`
	Kind    string          `json:"kind"` // log_filters, egress_rules
	Body    json.RawMessage `json:"body"`
}

// ConfigThreshold is the catalog threshold risk name of a CONFIG_ITEM kind (Common 5.5).
func ConfigThreshold(kind string) string {
	if kind == "egress_rules" {
		return "privileged"
	}
	return "change"
}

// EgressRules is an egress_rules body (LLD Client 9.2).
type EgressRules struct {
	Hosts         []EgressHost     `json:"hosts,omitempty"`
	MirrorDomains []MirrorDomain   `json:"mirror_domains,omitempty"`
	InternalRepos []InternalRepo   `json:"internal_repos,omitempty"`
	Redirects     *EgressRedirects `json:"redirects,omitempty"`
	Freshness     *Freshness       `json:"freshness,omitempty"`
}

type EgressHost struct {
	Host    string  `json:"host"`
	Ports   []int64 `json:"ports"`
	Purpose string  `json:"purpose"`
}

type MirrorDomain struct {
	Distro  string   `json:"distro"`
	Domains []string `json:"domains"`
}

type InternalRepo struct {
	Host  string   `json:"host"`
	CIDRs []string `json:"cidrs"`
	Ports []int64  `json:"ports"`
}

type EgressRedirects struct {
	Learn           *bool  `json:"learn,omitempty"`
	TTLS            *int64 `json:"ttl_s,omitempty"`
	MaxHostsPerTask *int64 `json:"max_hosts_per_task,omitempty"`
}

type Freshness struct {
	MaxMetadataAgeS         *int64   `json:"max_metadata_age_s,omitempty"`
	AllowWithoutValidUntil  []string `json:"allow_without_valid_until,omitempty"`
	AllowCheckValidUntilOff []string `json:"allow_check_valid_until_off,omitempty"`
	RequireSignedMetadata   *bool    `json:"require_signed_metadata,omitempty"`
	RPMUpdateMaxAgeS        *int64   `json:"rpm_update_max_age_s,omitempty"`
	UpdateRepos             []string `json:"update_repos,omitempty"`
	StaticRepos             []string `json:"static_repos,omitempty"`
}
