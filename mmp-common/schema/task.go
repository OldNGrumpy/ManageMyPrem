// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package schema

// ---- 5.4 TASK, 5.4.1 parameter specs, 5.4.2 artifact spec, 7.2 sandbox; 5.5 CONFIG_ITEM with Client 9 bodies

var stringItems = obj{members: m("type", req(constT{"string"}), "pattern", opt(tText),
	"enum", opt(arr{item: tText, min: 1, unique: true}), "max_len", req(between(1, 4096)))}

func strFits(x any, spec map[string]any) bool {
	s, ok := x.(string)
	if !ok || int64(len([]rune(s))) > num(spec, "max_len") {
		return false
	}
	if e, has := spec["enum"]; has {
		for _, v := range e.([]any) {
			if v == s {
				return true
			}
		}
		return false
	}
	return true
}

// defaultFits: a parameter's default must satisfy its own spec (N56).
func defaultFits(o map[string]any, p string) (string, bool) {
	d, has := o["default"]
	if !has {
		return pass()
	}
	ok := false
	switch o["type"] {
	case "string":
		ok = strFits(d, o)
	case "int":
		n, isInt := d.(int64)
		ok = isInt && num(o, "min") <= n && n <= num(o, "max")
	case "bool":
		_, ok = d.(bool)
	case "string_list":
		xs, isList := d.([]any)
		ok = isList && int64(len(xs)) <= num(o, "max_items")
		for _, x := range xs {
			ok = ok && strFits(x, o["items"].(map[string]any))
		}
	}
	if !ok {
		return fail(p + "/default")
	}
	return pass()
}

var paramSpec = obj{members: m(
	"type", req(enum("string", "int", "bool", "string_list")),
	"pattern", onlyOpt(is("type", "string"), tText),
	"enum", onlyOpt(is("type", "string"), arr{item: tText, min: 1, unique: true}),
	"max_len", only(is("type", "string"), between(1, 4096)),
	"min", only(is("type", "int"), anyInt()),
	"max", only(is("type", "int"), anyInt()),
	"items", only(is("type", "string_list"), stringItems),
	"max_items", only(is("type", "string_list"), between(1, 256)),
	"required", opt(tBool),
	"default", opt(anyT{}),
), rules: []rule{
	func(o map[string]any, p string) (string, bool) {
		if o["type"] == "int" {
			return less("min", "max", true)(o, p)
		}
		return pass()
	},
	defaultFits,
}}

var httpsPrefix = pat(`https://[\x21-\x7e]+`) // ASCII only (V3); the matching rules are artifact.MatchPrefix

var identities = map[string]checker{
	"sha256":       obj{members: m("type", req(constT{"sha256"}), "value", req(tDigest))},
	"authenticode": obj{members: m("type", req(constT{"authenticode"}), "publishers", req(nonEmptyList(tName)), "require_timestamp", req(tBool))},
	"winget-index": obj{members: m(
		"type", req(constT{"winget-index"}),
		"package_id", req(tWinget),
		"publishers", opt(list(tName)),
		"hash_only", opt(tBool),
		"installer_types", req(arr{item: enum("msi", "wix", "exe"), min: 1, unique: true}),
		"exe_switches", only(func(o map[string]any) bool {
			ts, _ := o["installer_types"].([]any)
			for _, t := range ts {
				if t == "exe" {
					return true
				}
			}
			return false
		}, strT{maxLen: 256, forbid: `"&|<>^%`}),
	), rules: []rule{func(o map[string]any, p string) (string, bool) {
		pubs, _ := o["publishers"].([]any)
		if (len(pubs) > 0) == (o["hash_only"] == true) { // exactly one of the two
			return fail(p + "/hash_only")
		}
		return pass()
	}}},
}

var unknownIdentity = obj{members: m("type", req(enum("sha256", "authenticode", "winget-index")))}

var artifactSpec = obj{members: m(
	"origins", req(nonEmptyList(httpsPrefix)),
	"redirect_origins", opt(list(httpsPrefix)),
	"identity", member{pres: always(required), dyn: func(o map[string]any) checker {
		if id, ok := o["identity"].(map[string]any); ok {
			if t, ok := id["type"].(string); ok && identities[t] != nil {
				return identities[t]
			}
		}
		return unknownIdentity
	}},
)}

var sandbox = obj{members: m( // N57: the 7.2 property names, all optional; qualifying is risk.Effective's job
	"NoNewPrivileges", opt(tBool), "ProtectSystem", opt(tText), "ReadWritePaths", opt(list(tText)),
	"CapabilityBoundingSet", opt(list(tText)), "PrivateDevices", opt(tBool), "ProtectKernelTunables", opt(tBool),
	"ProtectKernelModules", opt(tBool), "ProtectKernelLogs", opt(tBool), "ProtectControlGroups", opt(tBool),
	"RestrictAddressFamilies", opt(list(tText)), "ProtectHome", opt(tText),
)}

var (
	isBuiltin = is("kind", "builtin")
	isScript  = is("kind", "script")
)

var task = obj{members: m(
	"task_id", req(tTaskID),
	"version", req(tSemVer),
	"name", req(tName),
	"description", opt(tText),
	"os", req(nonEmptyList(obj{members: m("family", req(tOS), "min_version", req(tText))})), // N49
	"kind", req(enum("builtin", "script")),
	"action", only(isBuiltin, tAction), // N54
	"interpreter", only(isScript, enum("powershell", "bash", "sh")),
	"body", only(isScript, strT{maxBytes: 256 << 10}),
	"run_as", only(isScript, enum("system", "unprivileged")),
	"sandbox", onlyOpt(isScript, sandbox),
	"params", req(mapT{key: tParam, val: paramSpec}),
	"risk", req(tRisk),
	"reboot", req(enum("never", "may", "always")),
	"network", req(enum("none", "repo-egress", "artifact")),
	"artifact", only(is("network", "artifact"), artifactSpec),
	"timeout_s", req(between(1, 86400)),
	"output", req(obj{members: m("format", req(enum("text", "json")))}), // N77: no schema member in v1
	"idempotent", req(tBool),
	"expires_at", opt(tTime),
	"client_target", only(func(o map[string]any) bool { return isBuiltin(o) && o["action"] == "client.update" },
		obj{members: m("version", req(tSemVer), "security_version", req(tNonNeg))}),
)}

var logFilters = obj{members: m( // N59
	"linux", opt(obj{members: m("journald", req(list(obj{members: m(
		"units", opt(nonEmptyList(pat(`[A-Za-z0-9@._:-]+(\*[A-Za-z0-9@._:-]*)?|\*[A-Za-z0-9@._:-]+`))),
		"priority_max", req(between(0, 7)))})))}),
	"windows", opt(obj{members: m("eventlog", req(list(obj{
		members: m("channel", req(tName), "level_max", opt(between(0, 5)),
			"event_ids", opt(arr{item: between(0, 65535), min: 1, max: 64})),
		rules: []rule{func(o map[string]any, p string) (string, bool) {
			_, l := o["level_max"]
			_, e := o["event_ids"]
			if !l && !e {
				return fail(p + "/level_max")
			}
			return pass()
		}},
	})))}),
	"exclude", opt(arr{item: obj{members: m("message_regex", req(tName))}, max: 32}),
	"redact", opt(arr{item: obj{members: m("pattern", req(tName), "replace", req(tText))}, max: 32}),
	"max_entry_bytes", req(tPos),
	"daily_cap_bytes", req(tPos),
	"on_cap", req(enum("errors_only", "stop")),
)}

var (
	ports   = arr{item: intT{choices: []int64{80, 443}}, min: 1, unique: true}
	host    = pat(`[^*]+`)
	repoPat = pat(`\*?[^*]+\*?`)
)

var egressRules = obj{members: m(
	"hosts", opt(list(obj{members: m("host", req(host), "ports", req(ports), "purpose", req(tName))})),
	"mirror_domains", opt(list(obj{members: m("distro", req(tName), "domains", req(nonEmptyList(pat(`(\*\.)?[^*]+`))))})),
	"internal_repos", opt(list(obj{members: m("host", req(host), "cidrs", req(nonEmptyList(tName)), "ports", req(ports))})),
	"redirects", opt(obj{members: m("learn", opt(tBool), "ttl_s", opt(between(60, 3600)), "max_hosts_per_task", opt(between(1, 128)))}),
	"freshness", opt(obj{members: m(
		"max_metadata_age_s", opt(tNonNeg), "allow_without_valid_until", opt(list(host)),
		"allow_check_valid_until_off", opt(list(host)), "require_signed_metadata", opt(tBool),
		"rpm_update_max_age_s", opt(between(7*86400, 90*86400)),
		"update_repos", opt(list(repoPat)), "static_repos", opt(list(repoPat)))}),
)}

var configItem = obj{members: m(
	"item_id", req(tName), "version", req(tName),
	"kind", req(enum("log_filters", "egress_rules")),
	"body", member{pres: always(required), dyn: func(o map[string]any) checker {
		switch o["kind"] {
		case "log_filters":
			return logFilters
		case "egress_rules":
			return egressRules
		}
		return anyObj{}
	}},
)}
