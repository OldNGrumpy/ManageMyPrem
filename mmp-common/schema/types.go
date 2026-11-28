// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package schema

import (
	"encoding/base64"
	"strings"
)

// Formats (LLD Common 3, 4.3). Readings where the spec is silent are marked with their change-list row (v2.18 N48+).
var (
	tTime   = atLeast(0) // N48: Unix seconds, never negative
	tPos    = atLeast(1) // N48: versions, seqs, generations start at 1
	tNonNeg = atLeast(0) // N48: counts and durations
	tUUID   = pat(`[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}`)
	tDigest = pat(`sha256:[0-9a-f]{64}`)
	tEdKID  = pat(`ed25519:[0-9a-f]{32}`)
	tKID    = pat(`(ed25519|p256):[0-9a-f]{32}`)
	tWaKID  = pat(`wa:[0-9a-f]{32}`)
	tHex64  = pat(`[0-9a-f]{64}`)
	tTaskID = pat(`[a-z0-9][a-z0-9._-]{2,63}`)
	tWinget = pat(`[A-Za-z0-9][A-Za-z0-9.+_-]{0,127}`)
	tAAGUID = pat(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`) // N52
	tParam  = pat(`[a-z][a-z0-9_]{0,63}`)                                         // N56
	tHHMM   = pat(`([01][0-9]|2[0-3]):[0-5][0-9]`)
	tName   = nonEmpty()
	tText   = strT{}
	tBool   = boolT{}
	tB64    = b64T{}
	tPub32  = b64T{n: 32}
	tRisk   = enum("read-only", "change", "privileged")
	tOS     = enum("debian", "ubuntu", "rhel", "rocky", "alma", "sles", "opensuse", "windows")
	tColl   = enum("inventory", "health", "logs")
	tAlg    = enum("ed25519", "es256")
	tSemVer = pat(`(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)` +
		`(-((0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*)(\.(0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*))*))?` +
		`(\+([0-9a-zA-Z-]+(\.[0-9a-zA-Z-]+)*))?`)
	// Built-in actions, Common 7.3.
	tAction = enum("inventory.collect", "wua.scan", "pkg.list_updates", "logs.collect", "health.collect", "service.status",
		"service.restart", "wua.install", "pkg.upgrade", "system.reboot",
		"client.update", "pkg.install", "pkg.remove", "repo.add", "winget.upgrade")
	// Warnings, Common 12.
	tWarning = enum("W_CLOCK_ROLLBACK", "W_IPC_REJECTED", "W_ISOLATION_UNAVAILABLE", "W_DOWNGRADE", "W_COUNTER_REGRESSION",
		"W_STATE_CORRUPT", "W_STORAGE_FULL", "W_REPO_POLICY", "W_CRASH_LOOP", "W_UPDATE_FAILED",
		"W_OUTBOX_REJECTED", "W_REVOCATION_FORK")
	tBoot     = obj{members: map[string]member{"id": req(tName), "time": req(tTime)}} // N55
	tSvcActiv = obj{members: map[string]member{"name": req(tName), "active": req(tBool)}}
	tTimeSync = obj{members: map[string]member{"source": req(tText), "synchronized": req(tBool)}}
	tBuffer   = obj{members: map[string]member{"max_bytes": req(tNonNeg), "max_age_s": req(tNonNeg)}}
)

func list(c checker) arr         { return arr{item: c} }
func nonEmptyList(c checker) arr { return arr{item: c, min: 1} }
func set(c checker) arr          { return arr{item: c, unique: true} }

func m(kv ...any) map[string]member {
	out := map[string]member{}
	for i := 0; i < len(kv); i += 2 {
		out[kv[i].(string)] = kv[i+1].(member)
	}
	return out
}

// keyRules binds alg to the key (Common 4.2): ed25519 → "ed25519:" id and a 32-byte key; es256 → "p256:" id and
// a 65-byte uncompressed point (0x04 ‖ X ‖ Y). pub "" checks only the id.
func keyRules(pub string) []rule {
	rs := []rule{func(o map[string]any, p string) (string, bool) {
		want := "p256:"
		if o["alg"] == "ed25519" {
			want = "ed25519:"
		}
		if !strings.HasPrefix(o["key_id"].(string), want) {
			return fail(p + "/key_id")
		}
		return pass()
	}}
	if pub != "" {
		rs = append(rs, func(o map[string]any, p string) (string, bool) {
			raw, _ := base64.RawURLEncoding.DecodeString(o[pub].(string))
			ok := len(raw) == 32
			if o["alg"] != "ed25519" {
				ok = len(raw) == 65 && raw[0] == 4
			}
			if !ok {
				return fail(p + "/" + pub)
			}
			return pass()
		})
	}
	return rs
}

// ---- 5.1 POLICY, 6.4

var originKinds = set(enum("browser", "client"))

var policy = obj{members: m(
	"policy_version", req(tPos),
	"created_at", req(tTime),
	"mode", req(enum("simple", "hardened")),
	"roots", req(obj{
		members: m("threshold", req(tPos),
			"keys", req(nonEmptyList(obj{members: m("key_id", req(tEdKID), "pub", req(tPub32))}))),
		rules: []rule{func(o map[string]any, p string) (string, bool) { // N51
			if num(o, "threshold") > int64(len(o["keys"].([]any))) {
				return fail(p + "/threshold")
			}
			return pass()
		}},
	}),
	"catalog_signers", req(list(obj{members: m("key_id", req(tEdKID), "pub", req(tPub32), "name", req(tName))})),
	"catalog_thresholds", req(obj{members: m("read-only", req(tPos), "change", req(tPos), "privileged", req(tPos))}),
	"server_job_keys", req(nonEmptyList(obj{
		members: m("key_id", req(tKID), "alg", req(tAlg), "pub", req(tB64), "not_before", req(tTime), "not_after", req(tTime)),
		rules:   append(keyRules("pub"), less("not_before", "not_after", false)), // N63
	})),
	"server_tls_cas", req(nonEmptyList(obj{members: m("spki_sha256", req(tDigest), "cert", req(tB64))})), // N52
	"min_job_policy_version", req(tNonNeg),
	"device_cas", req(list(tB64)),
	"approvers", req(list(obj{members: m(
		"key_id", req(tWaKID), "user_id", req(tUUID), "display_name", req(tName), "credential_id", req(tB64),
		"alg", req(anyInt()), "public_key_spki", req(tB64), "device_bound", req(tBool), "aaguid", opt(tAAGUID),
		"roles", req(arr{item: enum("approve", "request", "device_record", "standing", "break_glass"), min: 1, unique: true}),
	)})),
	"approval_rules", req(obj{members: m( // N50: every member required
		"rp_id", req(tName),
		"origins", req(obj{members: m("browser", req(list(tName)), "client", req(list(tName)))}),
		"allowed", req(obj{members: m("job", req(originKinds), "batch", req(originKinds),
			"standing_approval", req(originKinds), "device_record", req(originKinds))}),
		"require_distinct_approver", req(tBool),
		"require_device_bound", req(tBool),
		"allowed_aaguids", req(set(tAAGUID)),
		"approval_max_age_s", req(tPos),
	)}),
	"risk_floors", opt(list(obj{members: m("task_id", req(tTaskID), "min_risk", req(tRisk))})),
	"risk_exceptions", opt(list(obj{members: m("task_id", req(tTaskID), "task_digest", req(tDigest), "risk", req(constT{"change"}))})),
	"min_catalog_generation", req(tNonNeg),
	"min_client_security_version", req(tNonNeg),
	"time", req(obj{members: m("tolerance_s", req(tNonNeg))}),
	"downgrade_ack", opt(constT{true}),
	"checkpoint_anchor", opt(obj{members: m("set_id", req(tUUID), "parts", req(nonEmptyList(tDigest)),
		"last_seq", req(tPos), "head_digest", req(tDigest))}),
), rules: []rule{func(o map[string]any, p string) (string, bool) { // N51
	n := int64(len(o["catalog_signers"].([]any)))
	th := o["catalog_thresholds"].(map[string]any)
	for _, k := range []string{"change", "privileged", "read-only"} {
		if num(th, k) > n {
			return fail(p + "/catalog_thresholds/" + k)
		}
	}
	return pass()
}}}

// ---- 5.2 BASELINE

var window = obj{
	members: m("id", req(tName), "days", req(arr{item: enum("mon", "tue", "wed", "thu", "fri", "sat", "sun"), min: 1, unique: true}),
		"start", req(tHHMM), "end", req(tHHMM), "tz", req(tName)),
	rules: []rule{func(o map[string]any, p string) (string, bool) { // N53
		if o["start"] == o["end"] {
			return fail(p + "/end")
		}
		return pass()
	}},
}

var classBaseline = obj{members: m(
	"maintenance_windows", req(list(window)),
	"reboot_windows", req(list(window)),
	"enforce_windows", req(tBool),
	"approval_required_for_change", req(tBool),
	"allow_standing_approvals", req(tBool),
	"max_advance_s", req(tNonNeg),
	"max_validity_s", req(obj{members: m("default", req(tPos), "privileged", req(tPos))}),
	"collector_limits", req(mapT{key: tColl, val: obj{
		members: m("min_interval_s", req(tPos), "max_interval_s", req(tPos)),
		rules:   []rule{less("min_interval_s", "max_interval_s", true)},
	}}),
	"buffer", req(tBuffer),
	"allowed_log_filter_sets", opt(set(tDigest)),
	"allowed_update_sources", req(set(enum("respect", "mmp"))),
	"start_margin_s", req(mapT{key: tAction, val: tNonNeg}),
	"winget_index_max_age_s", opt(tNonNeg),
)}

var baseline = obj{members: m("baseline_version", req(tPos), "created_at", req(tTime),
	"classes", req(mapT{key: tName, val: classBaseline}))}

// ---- 5.3 DEVICE_RECORD

var deviceRecord = obj{members: m(
	"device_id", req(tUUID), "record_version", req(tPos), "classes", req(set(tName)),
	"executor_key", req(obj{members: m("key_id", req(tKID), "alg", req(tAlg), "pub", req(tB64)), rules: keyRules("pub")}),
	"os_family", req(tOS), "enrolled_at", req(tTime),
)}
