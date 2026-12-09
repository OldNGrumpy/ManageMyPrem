// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package schema

import (
	"strconv"
	"strings"

	"mmp/common/canon"
	"mmp/common/refusal"
)

// wua.scan and wua.install structured results (Common 5.14; LLD Client 8.5), typed from what WUA returned in
// PoC-WinUpdate (Result1–Result9). The readings the documents leave open are change list v2.26 N113 onwards.

// WUAMaxUpdates caps the updates of one result: with the string caps below, the worst case is 253,901 JCS bytes (with truncated, source_endpoint, counts
// and classification),
// inside the 256 KiB structured cap (N121).
const WUAMaxUpdates = 100

// WUAMaxCount bounds each install count (N130) and each scan count.
const WUAMaxCount = 10000

// ScanClassifications are the values of a wua.scan update's optional classification: the Microsoft Update
// classification (the category of type UpdateClassification), mapped by its fixed category ID; other for a
// classification category with another ID or none at all.
var ScanClassifications = []string{"security", "critical", "definition", "update_rollup", "updates", "feature_pack",
	"service_pack", "tools", "drivers", "upgrades", "other"}

// ScanSeverities are the keys of wua.scan's counts (JCS order): the MSRC severity of each update the scan returned,
// unrated for a null severity.
var ScanSeverities = []string{"critical", "important", "low", "moderate", "unrated"}

// ScanSeverityKey is the counts key of an update's severity (nil or anything else: unrated).
func ScanSeverityKey(severity any) string {
	switch severity {
	case "Critical", "Important", "Moderate", "Low":
		return strings.ToLower(severity.(string))
	}
	return "unrated"
}

// listCounts is the rule of an optional counts member over a capped list (wua.scan, pkg.list_updates), as countsMatch
// for installs: with a reason every count is 0; the listed rows per key never exceed the count and equal it without
// truncated; truncated means more than max were counted. rowKey gives a row's key; keyOK refuses a count that can't
// be non-zero (pkg's security count when security_known is false). A result without counts (a client older than
// counts) passes.
func listCounts(keys []string, max int64, rowKey func(o, row map[string]any) string,
	keyOK func(o map[string]any, k string, c int64) bool) rule {
	return func(o map[string]any, p string) (string, bool) {
		counts, has := o["counts"].(map[string]any)
		if !has {
			return pass()
		}
		rows := map[string]int64{}
		for _, u := range o["updates"].([]any) {
			rows[rowKey(o, u.(map[string]any))]++
		}
		_, reason := o["reason"]
		var sum int64
		for _, k := range keys {
			c := num(counts, k)
			sum += c
			if reason && c != 0 || keyOK != nil && !keyOK(o, k, c) || rows[k] > c || o["truncated"] == false && rows[k] != c {
				return fail(p + "/counts/" + k)
			}
		}
		if o["truncated"] == true && sum <= max {
			return fail(p + "/truncated")
		}
		return pass()
	}
}

func countsObj(keys []string, max int64) obj {
	mm := map[string]member{}
	for _, k := range keys {
		mm[k] = req(between(0, max))
	}
	return obj{members: mm}
}

// EndpointPattern is the normalized WSUS URL of source_endpoint (N131): http(s), lower-case scheme and host, optional
// port, optional path without a trailing '/', no userinfo, query or fragment; at most 512 characters.
const EndpointPattern = `https?://([a-z0-9]([a-z0-9.-]*[a-z0-9])?|\[[0-9a-f:.]+\])(:[0-9]{1,5})?` +
	`(/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*[A-Za-z0-9._~!$&'()*+,;=:@%-])?`

var wuEndpoint = nullable{strT{re: pat(EndpointPattern).re, maxLen: 512}}

var resultKinds = []string{"failed", "installed", "not_applicable", "staged_by_os"} // JCS order

// endpointBySource: a URL only with source_used wsus (N131); with wsus it may also be null, when the executor couldn't
// read or normalize the WUServer value (N133). A null source_used (N139) therefore always has a null endpoint, in any
// state.
func endpointBySource(o map[string]any, p string) (string, bool) {
	if o["source_endpoint"] != nil && o["source_used"] != "wsus" {
		return fail(p + "/source_endpoint")
	}
	return pass()
}

// countsMatch: rows per result never exceed counts, equal them without truncated, and truncated means more than
// WUAMaxUpdates were selected (N130).
func countsMatch(o map[string]any, p string) (string, bool) {
	counts := o["counts"].(map[string]any)
	rows := map[string]int64{}
	for _, u := range o["updates"].([]any) {
		rows[u.(map[string]any)["result"].(string)]++
	}
	var sum int64
	for _, k := range resultKinds {
		c := num(counts, k)
		sum += c
		if rows[k] > c || o["truncated"] == false && rows[k] != c {
			return fail(p + "/counts/" + k)
		}
	}
	if o["truncated"] == true && sum <= WUAMaxUpdates {
		return fail(p + "/truncated")
	}
	return pass()
}

var (
	wuGUID = pat(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`) // N113: UpdateID, lowercase, no revision
	wuKB   = nullable{pat(`KB[0-9]{6,8}`)}                                       // N114: as the kbs parameter; null if none
	// N115: WUA text without control characters, so each code point is at most 4 bytes in JCS.
	wuTitle    = strT{re: pat(`[^\x00-\x1f]*`).re, minLen: 1, maxLen: 200}
	wuCategory = strT{re: pat(`[^\x00-\x1f]*`).re, minLen: 1, maxLen: 64}
	wuClient   = strT{re: pat(`[^\x00-\x1f]*`).re, minLen: 1, maxLen: 128}
	wuSource   = enum("wu", "mu", "wsus", "wufb-gpo", "wufb-mdm") // N119: INVENTORY update_source.kind
	wuHeldBack = obj{members: m(                                  // N120: as INVENTORY update_source.held_back (5.13)
		"paused_until", opt(tTime), "quality_deferral_days", opt(between(0, 365)),
		"feature_deferral_days", opt(between(0, 365)), "deferral_active", req(tBool))}
)

// truncatedFull: truncated only when the list was cut to WUAMaxUpdates (N121).
func truncatedFull(o map[string]any, p string) (string, bool) {
	if o["truncated"] == true && len(o["updates"].([]any)) != WUAMaxUpdates {
		return fail(p + "/truncated")
	}
	return pass()
}

func uniqueUpdateIDs(o map[string]any, p string) (string, bool) {
	seen := map[string]bool{}
	for i, u := range o["updates"].([]any) {
		id := u.(map[string]any)["update_id"].(string)
		if seen[id] {
			return fail(p + "/updates/" + strconv.Itoa(i) + "/update_id")
		}
		seen[id] = true
	}
	return pass()
}

var wuaScan = obj{members: m(
	"source_used", req(nullable{wuSource}), // N138, N139: null = source not established for the whole run
	"source_endpoint", req(wuEndpoint), // N131
	"held_back", req(wuHeldBack),
	"truncated", req(tBool), // N121
	"reason", opt(enum("timeout", "update_server_unavailable")), // N126: a failed scan, with no updates
	// Per severity over every update the scan returned, before the cut to WUAMaxUpdates. Optional: results of clients
	// older than counts stay valid; a current client always sends it, also in a failed scan (all 0).
	"counts", opt(countsObj(ScanSeverities, WUAMaxCount)),
	"updates", req(arr{max: WUAMaxUpdates, item: obj{members: m(
		"update_id", req(wuGUID),
		"kb", req(wuKB),
		"title", req(wuTitle),
		"categories", req(arr{item: wuCategory, max: 6, unique: true}),
		"severity", req(nullable{enum("Critical", "Important", "Moderate", "Low")}), // N116: MsrcSeverity, null if empty
		"size", req(tNonNeg), // N117: MaxDownloadSize in bytes, 0 = unknown
		"reboot", req(enum("never", "always", "may")), // N118: RebootBehavior 0, 1, 2
		// Optional: results of clients older than classification stay valid; a current client always sends it.
		"classification", opt(enum(ScanClassifications...)),
	)}}),
), rules: []rule{uniqueUpdateIDs, truncatedFull, func(o map[string]any, p string) (string, bool) {
	if _, has := o["reason"]; has && len(o["updates"].([]any)) > 0 {
		return fail(p + "/updates")
	}
	return pass()
}, endpointBySource, listCounts(ScanSeverities, WUAMaxUpdates, func(_, u map[string]any) string {
	return ScanSeverityKey(u["severity"])
}, nil)}}

var wuaInstall = obj{members: m(
	"source_used", req(nullable{wuSource}), // N138, N139: null = source not established for the whole run
	"source_endpoint", req(wuEndpoint), // N131
	"counts", req(obj{members: m("failed", req(between(0, WUAMaxCount)), "installed", req(between(0, WUAMaxCount)), // N130
		"not_applicable", req(between(0, WUAMaxCount)), "staged_by_os", req(between(0, WUAMaxCount)))}),
	"reboot_required", req(tBool),
	"truncated", req(tBool), // N121
	"reason", opt(enum("timeout", "update_server_unavailable")), // N127: failed before any update was selected
	"updates", req(arr{max: WUAMaxUpdates, item: obj{members: m(
		"kb", req(wuKB),
		"update_id", req(wuGUID),
		"result", req(enum("installed", "failed", "not_applicable", "staged_by_os")),
		"hresult", onlyOpt(is("result", "failed"), pat(`0x[0-9A-F]{8}`)), // N122
		"reason", onlyOpt(is("result", "failed"), enum("installer_busy", "update_server_unavailable", "download_failed", "timeout")),
		"installed_by", member{pres: func(o map[string]any) presence { // N123: ClientApplicationID from the WUA history
			switch o["result"] {
			case "staged_by_os":
				return required
			case "not_applicable":
				return optional
			}
			return forbidden
		}, sch: wuClient},
	)}}),
), rules: []rule{uniqueUpdateIDs, truncatedFull, func(o map[string]any, p string) (string, bool) { // N132: a staged update (counted over all selected, so also beyond the shown rows) means a reboot is pending
	if o["reboot_required"] == false && num(o["counts"].(map[string]any), "staged_by_os") > 0 {
		return fail(p + "/reboot_required")
	}
	return pass()
}, func(o map[string]any, p string) (string, bool) { // N127: a result-level reason means no update was selected
	if _, has := o["reason"]; has && len(o["updates"].([]any)) > 0 {
		return fail(p + "/updates")
	}
	return pass()
}, func(o map[string]any, p string) (string, bool) { // N127: and nothing was installed
	if _, has := o["reason"]; has && o["reboot_required"] == true {
		return fail(p + "/reboot_required")
	}
	return pass()
}, countsMatch, endpointBySource}}

// BuiltinResult runs the checks of a built-in result that need the whole RESULT payload (change list v2.27 N129),
// after the RESULT schema and Structured(action, structured) passed; the executor before signing, the server at intake
// and at recovery promotion. (a) R224: a finished wua.install RESULT's reboot_required equals
// structured.reboot_required (E_SCHEMA at /reboot_required, the copy). (b) A wua.* reason only in a failed RESULT, and
// a failed wua.* RESULT with structured carries a reason (E_SCHEMA at /structured/reason); that a reason comes with no
// updates is already Structured's rule. (c) The same reason rule for system.reboot (N224) and pkg.* (slice 9b; with
// pkg.upgrade's reboot_required copy as in (a)). Other actions pass.
func BuiltinResult(action string, result canon.Value) (refusal.Code, string) {
	r, _ := result.(map[string]any)
	s, has := r["structured"].(map[string]any)
	if (action != "wua.scan" && action != "wua.install" && action != "system.reboot" && action != "pkg.list_updates" && action != "pkg.upgrade") || !has {
		return refusal.OK, ""
	}
	state := r["state"]
	if (action == "wua.install" || action == "pkg.upgrade") && state == "finished" && r["reboot_required"] != s["reboot_required"] {
		return refusal.Schema, "/reboot_required"
	}
	if _, reason := s["reason"]; reason != (state == "failed") {
		return refusal.Schema, "/structured/reason"
	}
	return refusal.OK, ""
}
