// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package wua is the wua.scan and wua.install built-in actions (LLD Client 8.5, Common 5.14). This file holds the
// OS-independent rules, tested on Linux: the helper protocol, typing WUA's values into the result schema, the
// source decision (R233, R235, R236, R239), the 100-update cut (wua.SelectUpdates), install counts (R227), the
// transient update-server errors (U23) and held_back (8.1). The helper (COM) and the executor's run are in the
// _windows files.
package wua

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"mmp/common/canon"
	"mmp/common/refusal"
	"mmp/common/schema"
	commonwua "mmp/common/wua"
)

// Fixed values of 8.5.
const (
	ClientAppID        = "MMP"                                  // U6
	MUServiceID        = "7971f918-a847-4430-9279-4a52d1efe18d" // Microsoft Update (U4)
	SecurityCategoryID = "0fa1201d-4330-4fa8-8ae9-b877473b6441" // the "Security Updates" classification (all_security)
	Criteria           = "IsInstalled=0 and IsHidden=0 and Type='Software'"

	SSDefault       = 0
	SSWindowsUpdate = 2
	SSOthers        = 3

	SelectionTimeout = 2 * time.Minute  // R238
	ScanTimeout      = 15 * time.Minute // R238
)

// RetryDelays are the waits before the second and third scan after a transient update-server error (U23).
var RetryDelays = []time.Duration{2 * time.Minute, 10 * time.Minute}

// HelperReq is the helper's stdin.
type HelperReq struct {
	Op          string   `json:"op"`   // scan or install
	Mode        string   `json:"mode"` // respect or mmp (SETTINGS.update_source)
	KBs         []string `json:"kbs,omitempty"`
	AllSecurity bool     `json:"all_security,omitempty"`
	BootTime    int64    `json:"boot_time"` // for the staged_by_os history rule (U14)
}

// Msg is one JSON line the helper writes: "selection" first (R235), then "scan" (the scan, or the install's rescan),
// then for an install "install".
type Msg struct {
	Type string `json:"type"`
	// selection
	Selection    int    `json:"selection,omitempty"`
	ServiceID    string `json:"service_id,omitempty"`
	MURegistered bool   `json:"mu_registered,omitempty"`
	MUDefault    bool   `json:"mu_default,omitempty"`
	// scan
	HResult string      `json:"hresult,omitempty"` // a failed scan: 0x + 8 uppercase hex digits
	Error   string      `json:"error,omitempty"`
	Updates []RawUpdate `json:"updates,omitempty"`
	// install
	Rows           []RawRow `json:"rows,omitempty"`
	RebootRequired bool     `json:"reboot_required,omitempty"`
	// The 8.6 sources set before and after the install (N193).
	PendingBefore []string `json:"pending_before,omitempty"`
	PendingAfter  []string `json:"pending_after,omitempty"`
}

// 8.6 reboot-pending sources on Windows (PendingFileRenameOperations is never one, U7).
const (
	SrcCBS        = "cbs_reboot_pending"
	SrcWU         = "wu_reboot_required"
	SrcSystemInfo = "system_info_reboot_required"
)

// RebootDecision is wua.install's reboot_required with LLD Client 8.6's comparison (N193): IInstallationResult's
// RebootRequired, or a source newly set by the install (set after, not before). A source already set before the
// install can predate the task (an update the OS staged, U14) and doesn't count on its own. It also returns the newly
// set sources.
func RebootDecision(installer bool, before, after []string) (bool, []string) {
	was := map[string]bool{}
	for _, s := range before {
		was[s] = true
	}
	newly := []string{}
	for _, s := range after {
		if !was[s] {
			newly = append(newly, s)
		}
	}
	return installer || len(newly) > 0, newly
}

// ClassificationType is ICategory.Type of a Microsoft Update classification category.
const ClassificationType = "UpdateClassification"

// classificationIDs maps the fixed category ID (lowercase GUID) of each well-known Microsoft Update classification to
// its key in wua.scan's classification. Mapped by ID, never by name: names are localized.
var classificationIDs = map[string]string{
	SecurityCategoryID:                     "security",
	"e6cf1350-c01b-414d-a61f-263d14d133b4": "critical",
	"e0789628-ce08-4437-be74-2495b842f43b": "definition",
	"28bc880e-0592-4cbf-8f95-6d9b44a82b0f": "update_rollup",
	"cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83": "updates",
	"b54e7d24-7add-428f-8b75-90a396fa584f": "feature_pack",
	"68c5b0a3-d1a6-4553-ae49-01d3a7827828": "service_pack",
	"b4832bd8-e735-4761-8daf-37f882276dab": "tools",
	"ebfc1fc5-71a4-4f7b-9aca-3b9a503104a0": "drivers",
	"3689bdc8-b205-4af4-8d4a-a63924c5e9d5": "upgrades",
}

// Classification is the classification key of an update from the category IDs of its categories of type
// UpdateClassification: with several, the first in the order of schema.ScanClassifications (security first); an
// unknown ID or none at all is "other".
func Classification(classIDs []string) string {
	have := map[string]bool{}
	for _, id := range classIDs {
		if k, ok := classificationIDs[strings.ToLower(strings.TrimSpace(id))]; ok {
			have[k] = true
		}
	}
	for _, k := range schema.ScanClassifications {
		if have[k] {
			return k
		}
	}
	return "other"
}

// RawUpdate is an update as WUA describes it.
type RawUpdate struct {
	UpdateID   string   `json:"update_id"`
	KBs        []string `json:"kbs"` // KBArticleIDs without the "KB" prefix
	Title      string   `json:"title"`
	Categories []string `json:"categories"`
	Severity   string   `json:"severity"`
	Size       int64    `json:"size"`
	Reboot     int64    `json:"reboot"` // RebootBehavior: 0 never, 1 always, 2 can request
	Security   bool     `json:"security"`
	Class      string   `json:"classification"` // Classification of its UpdateClassification category IDs
}

// RawRow is one selected update's install outcome.
type RawRow struct {
	UpdateID    string `json:"update_id"`
	KB          string `json:"kb"` // "KB123456" or ""
	Severity    string `json:"severity"`
	Result      string `json:"result"` // installed, failed, not_applicable, staged_by_os
	HResult     string `json:"hresult,omitempty"`
	Reason      string `json:"reason,omitempty"`
	InstalledBy string `json:"installed_by,omitempty"`
}

var severities = map[string]bool{"Critical": true, "Important": true, "Moderate": true, "Low": true}

func clean(s string, max int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if r < 0x20 || r == utf8.RuneError {
			r = ' '
		}
		if n == max {
			break
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}

// UpdateID is WUA's UpdateID lowercase without a revision (N113).
func UpdateID(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.IndexByte(s, '.'); i >= 0 {
		s = s[:i]
	}
	return s
}

// KB is the first KB article as "KB<digits>", or nil when none fits the pattern (N114).
func KB(ids []string) any {
	for _, k := range ids {
		k = strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(k)), "KB")
		if n := len(k); n >= 6 && n <= 8 {
			if _, err := strconv.ParseUint(k, 10, 64); err == nil {
				return "KB" + k
			}
		}
	}
	return nil
}

func severity(s string) any {
	if severities[s] {
		return s
	}
	return nil // N116
}

var validClass = func() map[string]bool {
	v := map[string]bool{}
	for _, k := range schema.ScanClassifications {
		v[k] = true
	}
	return v
}()

// TypeUpdate turns a raw update into a scan row of Common 5.14 (classification "other" when the helper gave none).
func TypeUpdate(u RawUpdate) map[string]any {
	title := clean(u.Title, 200)
	if title == "" {
		title = UpdateID(u.UpdateID)
	}
	cats := []any{}
	seen := map[string]bool{}
	for _, c := range u.Categories {
		c = clean(c, 64)
		if c == "" || seen[c] || len(cats) == 6 {
			continue
		}
		seen[c] = true
		cats = append(cats, c)
	}
	size := u.Size
	if size < 0 {
		size = 0 // N117
	}
	reboot := map[int64]string{0: "never", 1: "always", 2: "may"}[u.Reboot]
	if reboot == "" {
		reboot = "may"
	}
	class := u.Class
	if !validClass[class] {
		class = "other"
	}
	return map[string]any{"update_id": UpdateID(u.UpdateID), "kb": KB(u.KBs), "title": title, "categories": cats,
		"severity": severity(u.Severity), "size": size, "reboot": reboot, "classification": class}
}

// Source is the run's source_used and source_endpoint (nil = JSON null).
type Source struct {
	Used, Endpoint *string
}

func strp(s string) *string { return &s }

func (s Source) values() (any, any) {
	var u, e any
	if s.Used != nil {
		u = *s.Used
	}
	if s.Used != nil && *s.Used == "wsus" && s.Endpoint != nil {
		e = *s.Endpoint
	}
	return u, e
}

// Policy is one snapshot of the update-source policy (the registry values of INVENTORY's update_source, 8.1, 10.1).
type Policy struct {
	Kind     string // wsus, wufb-mdm, wufb-gpo, or "" (no policy: Windows or Microsoft Update)
	WUServer string // raw WUServer, with wsus
	ReadOK   bool   // WUServer could be read (with wsus)
}

// PolicyFrom classifies registry values: WSUS = AU\UseWUServer=1 and WUServer set (U5); otherwise MDM deferrals
// (PolicyManager) give wufb-mdm and GPO deferrals wufb-gpo.
func PolicyFrom(gpo, gpoAU, mdm map[string]string) Policy {
	if gpoAU["UseWUServer"] == "1" && strings.TrimSpace(gpo["WUServer"]) != "" {
		return Policy{Kind: "wsus", WUServer: gpo["WUServer"], ReadOK: true}
	}
	if hasDeferral(mdm) {
		return Policy{Kind: "wufb-mdm"}
	}
	if hasDeferral(gpo) {
		return Policy{Kind: "wufb-gpo"}
	}
	return Policy{}
}

func hasDeferral(m map[string]string) bool {
	for k := range m {
		if strings.HasPrefix(k, "Defer") || strings.HasPrefix(k, "TargetReleaseVersion") || k == "BranchReadinessLevel" ||
			strings.HasPrefix(k, "ConfigureDeadline") || strings.HasPrefix(k, "PauseQuality") || strings.HasPrefix(k, "PauseFeature") {
			return true
		}
	}
	return false
}

// DecideSource is the run's source (R233, R235, R236, R239). sel is the helper's selection report, nil when the
// helper was killed before it reported. snaps are the policy reads of the run: before the helper, on every change
// notification, and after it. mmp mode: mu or wu from the report. respect mode: the first snapshot's kind, or mu/wu
// from the report when no policy applies; any read with another kind makes the source null, any read with another
// WUServer (or an unreadable or unnormalizable one) makes the endpoint null.
func DecideSource(mode string, sel *Msg, snaps []Policy) Source {
	if sel == nil {
		return Source{}
	}
	if mode == "mmp" {
		if sel.Selection == SSOthers {
			return Source{Used: strp("mu")}
		}
		return Source{Used: strp("wu")}
	}
	if len(snaps) == 0 {
		return Source{}
	}
	first := snaps[0]
	for _, s := range snaps[1:] {
		if s.Kind != first.Kind {
			return Source{}
		}
	}
	switch first.Kind {
	case "wsus":
		src := Source{Used: strp("wsus")}
		for _, s := range snaps[1:] {
			if s.WUServer != first.WUServer || !s.ReadOK {
				return src
			}
		}
		if !first.ReadOK {
			return src
		}
		if ep, err := commonwua.NormalizeEndpoint(first.WUServer); err == nil {
			src.Endpoint = strp(ep)
		}
		return src
	case "wufb-mdm", "wufb-gpo":
		return Source{Used: strp(first.Kind)}
	}
	if sel.MUDefault {
		return Source{Used: strp("mu")}
	}
	return Source{Used: strp("wu")}
}

// Transient says whether a scan HRESULT is a transient update-server error (U23): 0x8024401x, 0x8024402x and
// 0x80244007.
func Transient(hresult string) bool {
	h := strings.ToUpper(hresult)
	return strings.HasPrefix(h, "0X8024401") || strings.HasPrefix(h, "0X8024402") || h == "0X80244007"
}

// HeldBack builds held_back from the PolicyManager and GPO deferral values and the pause settings (8.1, U13, U20).
func HeldBack(gpo, mdm, updSettings, uxSettings map[string]string) map[string]any {
	hb := map[string]any{}
	days := func(keys ...string) (int64, bool) {
		for _, m := range []map[string]string{mdm, gpo} {
			for _, k := range keys {
				if v, err := strconv.ParseInt(m[k], 10, 64); err == nil && v >= 0 && v <= 365 {
					return v, true
				}
			}
		}
		return 0, false
	}
	active := false
	if q, ok := days("DeferQualityUpdatesPeriodInDays", "DeferQualityUpdatesPeriodinDays"); ok {
		hb["quality_deferral_days"] = q
		active = active || q > 0
	}
	if f, ok := days("DeferFeatureUpdatesPeriodInDays", "DeferFeatureUpdatesPeriodinDays"); ok {
		hb["feature_deferral_days"] = f
		active = active || f > 0
	}
	for _, v := range []string{uxSettings["PauseUpdatesExpiryTime"], updSettings["PausedQualityDate"]} {
		if t, err := time.Parse(time.RFC3339, strings.TrimSpace(v)); err == nil && t.After(time.Now()) {
			hb["paused_until"] = t.Unix()
			active = true
			break
		}
	}
	if updSettings["PausedQualityStatus"] == "1" || updSettings["PausedFeatureStatus"] == "1" {
		active = true
	}
	hb["deferral_active"] = active
	return hb
}

// finalize turns a result built from Go values into the canonical tree the schema checks and the signer use.
func finalize(m map[string]any) (map[string]any, error) {
	b, err := canon.Marshal(m)
	if err != nil {
		return nil, err
	}
	v, err := canon.Parse(b)
	if err != nil {
		return nil, err
	}
	return v.(map[string]any), nil
}

// ScanCounts counts typed scan rows per severity (schema.ScanSeverities). A count above schema.WUAMaxCount is sent
// as the cap, which keeps the result valid (still at least the listed rows, still above the 100 kept).
func ScanCounts(rows []any) map[string]any {
	n := map[string]int64{}
	for _, r := range rows {
		n[schema.ScanSeverityKey(r.(map[string]any)["severity"])]++
	}
	counts := map[string]any{}
	for _, k := range schema.ScanSeverities {
		counts[k] = min(n[k], schema.WUAMaxCount)
	}
	return counts
}

// ScanResult is a wua.scan result: the updates typed, the 100 most severe kept (N121), counts per severity over every
// distinct update before the cut.
func ScanResult(src Source, heldBack map[string]any, raw []RawUpdate) (map[string]any, error) {
	var ups []any
	seen := map[string]bool{}
	for _, u := range raw {
		t := TypeUpdate(u)
		if id := t["update_id"].(string); seen[id] {
			continue // the same update offered twice (two revisions): one row
		} else {
			seen[id] = true
		}
		ups = append(ups, t)
	}
	counts := ScanCounts(ups)
	kept, truncated := commonwua.SelectUpdates(ups)
	if kept == nil {
		kept = []any{}
	}
	u, e := src.values()
	return finalize(map[string]any{"source_used": u, "source_endpoint": e, "held_back": heldBack, "truncated": truncated,
		"counts": counts, "updates": kept})
}

// FailedScan is a failed scan's result: reason timeout or update_server_unavailable, no updates, every count 0 (R223,
// N126).
func FailedScan(src Source, heldBack map[string]any, reason string) (map[string]any, error) {
	u, e := src.values()
	return finalize(map[string]any{"source_used": u, "source_endpoint": e, "held_back": heldBack, "truncated": false,
		"counts": ScanCounts(nil), "reason": reason, "updates": []any{}})
}

// CountsLine is the stdout line for an install result's counts (N197): "installed 0, failed 0, not_applicable 0,
// staged_by_os 0".
func CountsLine(counts any) string {
	c, _ := counts.(map[string]any)
	var parts []string
	for _, k := range []string{"installed", "failed", "not_applicable", "staged_by_os"} {
		parts = append(parts, fmt.Sprintf("%s %v", k, c[k]))
	}
	return strings.Join(parts, ", ")
}

// InstallResult is a wua.install result: counts over every selected update (R227), the 100 most severe rows kept,
// reboot_required true whenever an update was staged by the OS (R229).
func InstallResult(src Source, rows []RawRow, rebootRequired bool) (map[string]any, error) {
	counts := map[string]any{"installed": int64(0), "failed": int64(0), "not_applicable": int64(0), "staged_by_os": int64(0)}
	var ups []any
	seen := map[string]bool{}
	for _, r := range rows {
		id := UpdateID(r.UpdateID)
		if seen[id] {
			continue
		}
		seen[id] = true
		if _, ok := counts[r.Result]; !ok {
			return nil, fmt.Errorf("wua: install row result %q", r.Result)
		}
		counts[r.Result] = counts[r.Result].(int64) + 1
		row := map[string]any{"update_id": id, "kb": KB([]string{r.KB}), "result": r.Result, "severity": severity(r.Severity)}
		switch r.Result {
		case "failed":
			if h, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(r.HResult), "0x"), 16, 32); err == nil && r.HResult != "" {
				row["hresult"] = fmt.Sprintf("0x%08X", h) // N122
			}
			if r.Reason != "" {
				row["reason"] = r.Reason
			}
		case "staged_by_os":
			by := clean(r.InstalledBy, 128)
			if by == "" {
				by = "unknown"
			}
			row["installed_by"] = by
			rebootRequired = true // R229
		case "not_applicable":
			if by := clean(r.InstalledBy, 128); by != "" {
				row["installed_by"] = by
			}
		}
		ups = append(ups, row)
	}
	kept, truncated := commonwua.SelectUpdates(ups)
	for _, k := range kept {
		delete(k.(map[string]any), "severity") // only for the order; not an install member
	}
	if kept == nil {
		kept = []any{}
	}
	u, e := src.values()
	return finalize(map[string]any{"source_used": u, "source_endpoint": e, "reboot_required": rebootRequired,
		"truncated": truncated, "counts": counts, "updates": kept})
}

// FailedInstall is an install that failed before selecting any update (R225, N127).
func FailedInstall(src Source, reason string) (map[string]any, error) {
	u, e := src.values()
	return finalize(map[string]any{"source_used": u, "source_endpoint": e, "reboot_required": false, "truncated": false,
		"counts": map[string]any{"installed": int64(0), "failed": int64(0), "not_applicable": int64(0), "staged_by_os": int64(0)},
		"reason": reason, "updates": []any{}})
}

// Check is the executor's check of a result object before signing: depth and size (CheckStructured is the caller's,
// with the whole RESULT), then the action schema.
func Check(action string, v map[string]any) error {
	if code, path := schema.Structured(action, v); code != refusal.OK {
		return fmt.Errorf("%s at %s", code, path)
	}
	return nil
}

// WantedKB says whether a selected update matches the install parameters: one of kbs, or a security update with
// all_security.
func WantedKB(u RawUpdate, kbs map[string]bool, allSecurity bool) bool {
	if allSecurity && u.Security {
		return true
	}
	if k, ok := KB(u.KBs).(string); ok && kbs[k] {
		return true
	}
	for _, k := range u.KBs {
		if kbs["KB"+strings.TrimPrefix(strings.ToUpper(k), "KB")] {
			return true
		}
	}
	return false
}

// SortedKBs lists kbs for messages.
func SortedKBs(kbs map[string]bool) []string {
	var out []string
	for k := range kbs {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// NotOffered lists the requested KBs no row covers (not offered by the install's rescan, so never selected).
func NotOffered(kbs []string, rows []RawRow) []string {
	have := map[string]bool{}
	for _, r := range rows {
		have[strings.ToUpper(r.KB)] = true
	}
	var out []string
	for _, k := range kbs {
		if !have[strings.ToUpper(k)] {
			out = append(out, strings.ToUpper(k))
		}
	}
	sort.Strings(out)
	return out
}
