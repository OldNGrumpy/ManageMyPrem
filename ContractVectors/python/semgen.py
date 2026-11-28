# SPDX-License-Identifier: AGPL-3.0-only
# Repository: https://github.com/OldNGrumpy/ManageMyPrem
"""Writes testvectors/semantic.json: the semantic checks after the schema (LLD Common v0.23 4.5 step 6, R203, N78).

Run: python3 semgen.py <outdir>   (default ../testvectors). Only writes semantic.json; never imports gen.py.
Each case is {type, payload[, fill][, nest][, via]} -> {code, path}. "fill" maps a JSON pointer to [text, n]: before the
checks the member is set to text repeated n times (keeps the multi-hundred-KiB RESULT cases small on disk). "nest" maps a
JSON pointer to n: the member is wrapped in n arrays in memory (a depth the payload bytes couldn't carry, N112).
"via": "validate" runs the payload bytes through semantic.Validate (strict parse, schema, semantic) instead. Every payload must
pass the schema (schemas.validate) and every expectation is written by hand; the generator stops unless ref.py's
semantic_check agrees.
"""
import base64
import copy
import hashlib
import json
import os
import sys

import ref
import schemas

OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", "testvectors")
DEL = object()


def b64(b):
    return base64.urlsafe_b64encode(bytes(b)).decode().rstrip("=")


def kid(prefix, raw):
    return prefix + hashlib.sha256(bytes(raw)).hexdigest()[:32]


def U(n):
    return "0193f0a2-0000-7000-8000-%012x" % n


def D(c):
    return "sha256:" + c * 64


def mut(base, path, value=DEL):
    out = copy.deepcopy(base)
    parts = [p.replace("~1", "/").replace("~0", "~") for p in path.split("/")[1:]]
    cur = out
    for p in parts[:-1]:
        cur = cur[int(p)] if isinstance(cur, list) else cur[p]
    last = parts[-1]
    if isinstance(cur, list):
        if value is DEL:
            del cur[int(last)]
        else:
            cur[int(last)] = value
    elif value is DEL:
        del cur[last]
    else:
        cur[last] = value
    return out


def muts(base, *changes):
    for path, value in changes:
        base = mut(base, path, value)
    return base


# ---- keys: Ed25519 public keys are any 32 bytes for the key ID; the P-256 key is the curve's generator G
ED1, ED2, ED3, ED4 = [bytes([n]) * 32 for n in (1, 2, 3, 4)]
GX = bytes.fromhex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296")
GY = bytes.fromhex("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
P256 = b"\x04" + GX + GY
P256_OFF = b"\x04" + GX + (int.from_bytes(GY, "big") + 1).to_bytes(32, "big")      # not on the curve
CRED = b"credential-1"
T0 = 1763450000
BOOT = {"id": "6f1c2d9e-8a7b-4c3d-9e2f-1a2b3c4d5e6f", "time": 1763400000}

POLICY = {
    "policy_version": 3, "created_at": T0, "mode": "hardened",
    "roots": {"threshold": 1, "keys": [{"key_id": kid("ed25519:", ED1), "pub": b64(ED1)}]},
    "catalog_signers": [{"key_id": kid("ed25519:", ED2), "pub": b64(ED2), "name": "B"},
                        {"key_id": kid("ed25519:", ED3), "pub": b64(ED3), "name": "C"}],
    "catalog_thresholds": {"read-only": 1, "change": 1, "privileged": 2},
    "server_job_keys": [{"key_id": kid("p256:", P256), "alg": "es256", "pub": b64(P256), "not_before": T0, "not_after": T0 + 86400},
                        {"key_id": kid("ed25519:", ED4), "alg": "ed25519", "pub": b64(ED4), "not_before": T0, "not_after": T0 + 86400}],
    "server_tls_cas": [{"spki_sha256": D("c"), "cert": b64(b"DER-cert")}],
    "min_job_policy_version": 1, "device_cas": [b64(b"DER-ca")],
    "approvers": [{"key_id": kid("wa:", CRED), "user_id": U(70), "display_name": "Approver One", "credential_id": b64(CRED), "alg": -8,
                   "public_key_spki": b64(b"spki"), "device_bound": True, "roles": ["approve"]}],
    "approval_rules": {"rp_id": "mmp.example.com", "origins": {"browser": [], "client": ["mmp-approve:"]},
                       "allowed": {"job": ["client"], "batch": ["client"], "standing_approval": ["client"], "device_record": ["client"]},
                       "require_distinct_approver": True, "require_device_bound": False, "allowed_aaguids": [],
                       "approval_max_age_s": 86400},
    "min_catalog_generation": 1, "min_client_security_version": 1, "time": {"tolerance_s": 300},
}
DEVREC = {"device_id": U(1), "record_version": 1, "classes": ["office"],
          "executor_key": {"key_id": kid("ed25519:", ED4), "alg": "ed25519", "pub": b64(ED4)}, "os_family": "ubuntu", "enrolled_at": T0}
DEVREC_P256 = mut(DEVREC, "/executor_key", {"key_id": kid("p256:", P256), "alg": "es256", "pub": b64(P256)})
TASK = {"task_id": "disk-report", "version": "1.0.0", "name": "Disk report", "os": [{"family": "ubuntu", "min_version": "22.04"}],
        "kind": "script", "interpreter": "bash", "body": "df -h\n", "run_as": "unprivileged",
        "params": {"mount": {"type": "string", "pattern": "/[a-z/]*", "max_len": 256},
                   "exclude": {"type": "string_list", "items": {"type": "string", "max_len": 64, "pattern": "[a-z0-9]+"}, "max_items": 4}},
        "risk": "read-only", "reboot": "never", "network": "none", "timeout_s": 300, "output": {"format": "text"}, "idempotent": True}
TASK_BUILTIN = {"task_id": "svc-status", "version": "1.0.0", "name": "Service status", "os": [{"family": "ubuntu", "min_version": "22.04"}],
                "kind": "builtin", "action": "service.status", "params": {}, "risk": "read-only", "reboot": "never", "network": "none",
                "timeout_s": 60, "output": {"format": "json"}, "idempotent": True}
LOGF = {"item_id": "logs-default", "version": "1", "kind": "log_filters",
        "body": {"exclude": [{"message_regex": "^pam_unix\\(cron:session\\)"}],
                 "redact": [{"pattern": "(?i)(password|token|secret)=\\S+", "replace": "$1=***"}],
                 "max_entry_bytes": 8192, "daily_cap_bytes": 20971520, "on_cap": "errors_only"}}
EGRESS = {"item_id": "egress-extra", "version": "1", "kind": "egress_rules",
          "body": {"internal_repos": [{"host": "repo.corp.example", "cidrs": ["10.20.5.0/24"], "ports": [443]},
                                      {"host": "mirror.corp.example", "cidrs": ["192.168.0.0/16", "fd12:3456:789a::/48"], "ports": [80]}]}}
RESULT = {"job_id": U(100), "run_id": U(400), "device_id": U(1), "task_digest": D("a"), "job_digest": D("b"), "boot": BOOT,
          "started_boot": BOOT, "state": "finished", "exit_code": 0, "stdout": "ok\n", "stderr": "", "stdout_truncated": False,
          "stderr_truncated": False, "output_reduced": False, "reboot_required": False, "structured": {"a": "b"}}

C = []


def ok(name, typ, p, fill=None, **kw):
    C.append((name, typ, p, dict(kw, fill=fill), ("", "")))


def bad(name, typ, p, code, path, fill=None, **kw):
    C.append((name, typ, p, dict(kw, fill=fill), (code, path)))


# 1. key ID matches its public key (Common 3)
ok("POLICY: every key ID matches its key, P-256 job key is a curve point", "POLICY", POLICY)
bad("POLICY: root key ID of another key", "POLICY", mut(POLICY, "/roots/keys/0/key_id", kid("ed25519:", ED2)), "E_SCHEMA", "/roots/keys/0/key_id")
bad("POLICY: root key ID one hex digit off", "POLICY", mut(POLICY, "/roots/keys/0/key_id", kid("ed25519:", ED1)[:-1] + "0"
    if not kid("ed25519:", ED1).endswith("0") else kid("ed25519:", ED1)[:-1] + "1"), "E_SCHEMA", "/roots/keys/0/key_id")
bad("POLICY: second catalog signer's key ID is the first's", "POLICY", mut(POLICY, "/catalog_signers/1/key_id", kid("ed25519:", ED2)),
    "E_SCHEMA", "/catalog_signers/1/key_id")
bad("POLICY: es256 job key ID over the X coordinate only", "POLICY", mut(POLICY, "/server_job_keys/0/key_id", kid("p256:", GX)),
    "E_SCHEMA", "/server_job_keys/0/key_id")
bad("POLICY: es256 job key not on the curve (checked before its ID)", "POLICY",
    muts(POLICY, ("/server_job_keys/0/pub", b64(P256_OFF)), ("/server_job_keys/0/key_id", kid("p256:", P256_OFF))), "E_SCHEMA", "/server_job_keys/0/pub")
bad("POLICY: ed25519 job key with an ID derived from another key", "POLICY", mut(POLICY, "/server_job_keys/1/key_id", kid("ed25519:", ED1)),
    "E_SCHEMA", "/server_job_keys/1/key_id")
bad("POLICY: two failures, the first in JCS order (catalog_signers before roots)", "POLICY",
    muts(POLICY, ("/roots/keys/0/key_id", kid("ed25519:", ED3)), ("/catalog_signers/0/key_id", kid("ed25519:", ED3))),
    "E_SCHEMA", "/catalog_signers/0/key_id")
ok("DEVICE_RECORD: ed25519 executor key", "DEVICE_RECORD", DEVREC)
ok("DEVICE_RECORD: es256 executor key", "DEVICE_RECORD", DEVREC_P256)
bad("DEVICE_RECORD: executor key ID of another key", "DEVICE_RECORD", mut(DEVREC, "/executor_key/key_id", kid("ed25519:", ED1)),
    "E_SCHEMA", "/executor_key/key_id")
bad("DEVICE_RECORD: es256 key ID computed as if ed25519 (prefix fixed to p256:)", "DEVICE_RECORD",
    mut(DEVREC_P256, "/executor_key/key_id", "p256:" + hashlib.sha256(P256[1:]).hexdigest()[:32]), "E_SCHEMA", "/executor_key/key_id")
bad("DEVICE_RECORD: es256 point off the curve", "DEVICE_RECORD",
    muts(DEVREC_P256, ("/executor_key/pub", b64(P256_OFF)), ("/executor_key/key_id", kid("p256:", P256_OFF))), "E_SCHEMA", "/executor_key/pub")
bad("DEVICE_RECORD: es256 point with x = p (out of range)", "DEVICE_RECORD",
    muts(DEVREC_P256, ("/executor_key/pub", b64(b"\x04" + ref._P.to_bytes(32, "big") + GY)),
         ("/executor_key/key_id", kid("p256:", b"\x04" + ref._P.to_bytes(32, "big") + GY))), "E_SCHEMA", "/executor_key/pub")

# 2. approver key ID = wa: of the credential ID (3, R205)
bad("POLICY: approver key ID of another credential", "POLICY", mut(POLICY, "/approvers/0/key_id", kid("wa:", b"credential-2")),
    "E_SCHEMA", "/approvers/0/key_id")
bad("POLICY: approver key ID over the base64url text instead of the raw credential ID", "POLICY",
    mut(POLICY, "/approvers/0/key_id", kid("wa:", b64(CRED).encode())), "E_SCHEMA", "/approvers/0/key_id")
bad("POLICY: approvers come first in JCS order", "POLICY",
    muts(POLICY, ("/approvers/0/key_id", kid("wa:", b"x")), ("/catalog_signers/0/key_id", kid("ed25519:", ED3))), "E_SCHEMA", "/approvers/0/key_id")

# 3. RE2 validity (Go regexp/syntax, Perl flags)
RE2_OK = ["", "a", "[a-z/]*", "(?i)(password|token|secret)=\\S+", "^pam_unix\\(cron:session\\)", "\\d{1,3}", "a{1000}", "a{2,}",
          "x{0}", "(?P<n>a)", "(?<n>a)", "(?i:ab)", "(?i-s:a)", "(?U)a*", "\\pL", "\\p{Greek}", "\\p{^Greek}", "\\PL", "\\pN+",
          "\\p{Any}", "[[:alpha:]]", "[[:^digit:]x]", "[]a]", "[a-]", "[^\\n]", "[\\d\\s-]", "\\x41", "\\x{263a}", "\\012", "\\12",
          "\\0", "\\Qa.b*\\E+", "\\Qopen", "\\z", "\\A", "a*?", "a+?", "a??", "a{2}?", "^*", "\\b*", "{", "a{,2}", "a{2", "a{01}",
          "}", "]", "\\.", "\\ ", "()", "()*", "a|", "|", "(?:a{2}){500}", "(?i)é", "a*(?i)*", "a*\\Q\\E*", "\\-", "[\\]]"]
RE2_BAD = [("(?=a)", "lookahead"), ("((?=a)", "lookahead with an extra open group (paren balance can't hide it)"), ("(?!a)", "negative lookahead"), ("(?<=a)b", "lookbehind"), ("(?<!a)b", "negative lookbehind"),
           ("(a)\\1", "backreference"), ("\\k<n>", "named backreference"), ("(?P=n)", "Python named backreference"),
           ("a**", "stacked repetition"), ("a*+", "possessive"), ("a++", "possessive plus"), ("a{2}{3}", "stacked counted repetition"),
           ("a*?*", "repetition after a lazy one"), ("*a", "missing argument"), ("(*)", "missing argument in a group"),
           ("a|*", "missing argument after |"), ("(?i)*", "missing argument after flags"), ("(", "unclosed group"), (")", "unexpected )"),
           ("a)", "unexpected ) after a literal"), ("[a", "unclosed class"), ("[]", "empty class"), ("[z-a]", "reversed range"),
           ("\\8", "\\8"), ("\\18", "backreference \\1 then 8"), ("\\Z", "\\Z"), ("\\C", "\\C"), ("\\G", "\\G"), ("\\h", "\\h"),
           ("\\p{Foo}", "unknown Unicode class"), ("\\p", "\\p at the end"), ("\\p{L", "unclosed \\p{"), ("[[:foo:]]", "unknown POSIX class"),
           ("a{1001}", "repeat over 1000"), ("a{2,1}", "max below min"), ("(a{500}){3}", "nested repeat over 1000"),
           ("((a{10}){10}){11}", "three levels over 1000"), ("(?P<>a)", "empty capture name"), ("(?P<n-1>a)", "capture name with -"),
           ("(?x)a", "flag x"), ("(?#c)", "comment group"), ("\\é", "escaped non-ASCII"), ("[\\b]", "\\b in a class"),
           ("\\x4g", "bad hex"), ("\\x{110000}", "hex above U+10FFFF"), ("\\x{}", "empty hex"), ("\\x", "\\x at the end"),
           ("(?i", "unclosed flags"), ("(?P<n>a", "unclosed named group"), ("\\", "trailing backslash"), ("a\\", "trailing backslash after a"),
           ("(?-)a", "negation without a flag"), ("(?i-)a", "negation without a flag after i"), ("(?--i)a", "double negation"),
           ("(?P<n", "named group without >"), ("[a-\\d]", "range to a class")]
for i, pat in enumerate(RE2_OK):
    ok("RE2 valid: %s" % json.dumps(pat), "TASK", mut(TASK, "/params/mount/pattern", pat))
for pat, why in RE2_BAD:
    bad("RE2 invalid (%s): %s" % (why, json.dumps(pat)), "TASK", mut(TASK, "/params/mount/pattern", pat), "E_SCHEMA", "/params/mount/pattern")
bad("RE2: string_list item pattern invalid", "TASK", mut(TASK, "/params/exclude/items/pattern", "(?=x)"), "E_SCHEMA", "/params/exclude/items/pattern")
bad("RE2: params in JCS order (exclude before mount)", "TASK",
    muts(TASK, ("/params/exclude/items/pattern", "(?=x)"), ("/params/mount/pattern", "(?=y)")), "E_SCHEMA", "/params/exclude/items/pattern")
ok("CONFIG_ITEM log_filters: the Client 9.1 expressions", "CONFIG_ITEM", LOGF)
bad("CONFIG_ITEM log_filters: exclude with a lookahead", "CONFIG_ITEM", mut(LOGF, "/body/exclude/0/message_regex", "^(?!cron)"),
    "E_SCHEMA", "/body/exclude/0/message_regex")
bad("CONFIG_ITEM log_filters: redact with a backreference", "CONFIG_ITEM", mut(LOGF, "/body/redact/0/pattern", "(a)\\1"),
    "E_SCHEMA", "/body/redact/0/pattern")
bad("CONFIG_ITEM log_filters: exclude before redact", "CONFIG_ITEM",
    muts(LOGF, ("/body/redact/0/pattern", "a**"), ("/body/exclude/0/message_regex", "a**")), "E_SCHEMA", "/body/exclude/0/message_regex")

STANDING = {"standing_id": U(300), "valid_from": T0, "valid_until": T0 + 86400,
            "tasks": [{"task_id": "disk-report", "param_constraints": {"mount": {"pattern": "/var(/.*)?"}, "zone": {"enum": ["a"]}}},
                      {"task_id": "svc-status", "param_constraints": {"a_unit": {"pattern": "[a-z]+\\.service"},
                                                                      "b_unit": {"pattern": "ssh.*", "max_len": 64}}}],
            "device_classes": ["office"], "max_jobs_per_device_per_day": 4, "purpose": "daily checks"}
ok("STANDING_APPROVAL: constraint patterns valid RE2 (N104)", "STANDING_APPROVAL", STANDING)
ok("STANDING_APPROVAL: no constraints at all", "STANDING_APPROVAL", mut(STANDING, "/tasks", [{"task_id": "disk-report"}]))
bad("STANDING_APPROVAL: constraint pattern with a lookahead", "STANDING_APPROVAL", mut(STANDING, "/tasks/0/param_constraints/mount/pattern", "/var(?!/lib)"),
    "E_SCHEMA", "/tasks/0/param_constraints/mount/pattern")
bad("STANDING_APPROVAL: constraint pattern with a backreference, second task's second constraint", "STANDING_APPROVAL",
    mut(STANDING, "/tasks/1/param_constraints/b_unit/pattern", "(ssh)\\1"), "E_SCHEMA", "/tasks/1/param_constraints/b_unit/pattern")
bad("STANDING_APPROVAL: unclosed group in the second constraint", "STANDING_APPROVAL",
    mut(STANDING, "/tasks/1/param_constraints/b_unit/pattern", "(ssh"), "E_SCHEMA", "/tasks/1/param_constraints/b_unit/pattern")
bad("STANDING_APPROVAL: first failing constraint in JCS order (a_unit before b_unit)", "STANDING_APPROVAL",
    muts(STANDING, ("/tasks/1/param_constraints/b_unit/pattern", "a**"), ("/tasks/1/param_constraints/a_unit/pattern", "(?<=x)a")),
    "E_SCHEMA", "/tasks/1/param_constraints/a_unit/pattern")
bad("STANDING_APPROVAL: first task before second", "STANDING_APPROVAL",
    muts(STANDING, ("/tasks/1/param_constraints/a_unit/pattern", "a**"), ("/tasks/0/param_constraints/mount/pattern", "\\Z")),
    "E_SCHEMA", "/tasks/0/param_constraints/mount/pattern")
bad("STANDING_APPROVAL: checked as written (a pattern only valid once anchored as ^(?:p)$ is refused)", "STANDING_APPROVAL",
    mut(STANDING, "/tasks/0/param_constraints/mount/pattern", "a)|(b"), "E_SCHEMA", "/tasks/0/param_constraints/mount/pattern")

# 3b. N110: a parameter default matches its pattern with the executor's anchored matcher (^(?:pattern)$)
def P(name, spec):
    return mut(TASK, "/params/" + name, spec)
ok("N110 default matches its pattern", "TASK", mut(TASK, "/params/mount/default", "/var/lib"))
bad("N110 default doesn't match its pattern", "TASK", mut(TASK, "/params/mount/default", "var/lib"), "E_SCHEMA", "/params/mount/default")
bad("N110 partial match only passes unanchored ([0-9]+ vs 12a)", "TASK", P("port", {"type": "string", "pattern": "[0-9]+", "max_len": 5, "default": "12a"}),
    "E_SCHEMA", "/params/port/default")
ok("N110 [0-9]+ vs 12", "TASK", P("port", {"type": "string", "pattern": "[0-9]+", "max_len": 5, "default": "12"}))
bad("N110 alternation anchored as a whole (a|b vs ab)", "TASK", P("mode", {"type": "string", "pattern": "a|b", "max_len": 2, "default": "ab"}),
    "E_SCHEMA", "/params/mode/default")
ok("N110 alternation a|b vs b", "TASK", P("mode", {"type": "string", "pattern": "a|b", "max_len": 2, "default": "b"}))
bad("N110 $ is the end of the text, not before a final newline (x$ vs x\\n)", "TASK",
    P("mode", {"type": "string", "pattern": "x$", "max_len": 2, "default": "x\n"}), "E_SCHEMA", "/params/mode/default")
bad("N110 $ then \\n never matches (Python's $ would match before the final newline)", "TASK",
    P("mode", {"type": "string", "pattern": "x$\\n", "max_len": 2, "default": "x\n"}), "E_SCHEMA", "/params/mode/default")
ok("N110 no pattern: any default within the schema", "TASK", P("label", {"type": "string", "max_len": 16, "default": "anything Goes!"}))
ok("N110 list default, every item matches items.pattern", "TASK", mut(TASK, "/params/exclude/default", ["tmpfs", "overlay", "sq9"]))
bad("N110 list default, item 2 doesn't match", "TASK", mut(TASK, "/params/exclude/default", ["tmpfs", "Overlay", "x y"]),
    "E_SCHEMA", "/params/exclude/default/1")
ok("N110 list default, items without a pattern", "TASK",
   P("tags", {"type": "string_list", "items": {"type": "string", "max_len": 16}, "max_items": 2, "default": ["Any thing", ""]}))
ok("N110 empty list default", "TASK", mut(TASK, "/params/exclude/default", []))
bad("N110 invalid pattern reported before its default", "TASK", muts(TASK, ("/params/mount/pattern", "(?=/)"), ("/params/mount/default", "x")),
    "E_SCHEMA", "/params/mount/pattern")
bad("N110 parameters in JCS order (exclude before mount)", "TASK",
    muts(TASK, ("/params/mount/default", "x"), ("/params/exclude/default", ["A"])), "E_SCHEMA", "/params/exclude/default/0")
bad("N110 a bad default before the read-only rule", "TASK", muts(TASK, ("/params/mount/default", "x"), ("/run_as", "system")),
    "E_SCHEMA", "/params/mount/default")

# 4. private CIDRs in egress_rules (Client 9.2)
CIDR_OK = ["10.0.0.0/8", "10.20.5.0/24", "10.255.255.255/32", "172.16.0.0/12", "172.31.255.0/24", "192.168.0.0/16", "192.168.1.128/25",
           "fc00::/7", "fd00::/8", "fd12:3456:789a::/48", "FD12:3456:789A::/48", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"]
CIDR_BAD = [("8.8.8.0/24", "public IPv4"), ("10.0.0.0/7", "wider than 10/8"), ("172.15.0.0/16", "just below 172.16/12"),
            ("172.32.0.0/16", "just above 172.16/12"), ("172.16.0.0/11", "wider than 172.16/12"), ("192.168.0.0/15", "wider than 192.168/16"),
            ("100.64.0.0/10", "CGNAT (not counted as private, open point)"), ("127.0.0.0/8", "loopback"), ("169.254.0.0/16", "link-local"),
            ("0.0.0.0/0", "everything"), ("fc00::/6", "wider than fc00::/7"), ("fe80::/10", "IPv6 link-local"), ("::1/128", "IPv6 loopback"),
            ("2001:db8::/32", "public IPv6"), ("::ffff:10.0.0.0/104", "IPv4-mapped IPv6"), ("10.20.5.1/24", "host bits set"),
            ("fd00::1/64", "IPv6 host bits set"), ("10.20.5.0", "no prefix length"), ("10.20.5.0/33", "prefix over 32"),
            ("10.20.5.0/024", "leading zero in the prefix length"), ("010.20.5.0/24", "leading zero in an octet"),
            ("fd00::%eth0/64", "zone"), ("fd00::/129", "prefix over 128"), ("10.20.5.0/", "empty prefix length"),
            ("10.20.5.0/+8", "signed prefix length"), (" 10.0.0.0/8", "leading space"), ("10/8", "short IPv4 form")]
ok("CONFIG_ITEM egress_rules: private IPv4 and IPv6 CIDRs", "CONFIG_ITEM", EGRESS)
for c in CIDR_OK:
    ok("CIDR private: %s" % c, "CONFIG_ITEM", mut(EGRESS, "/body/internal_repos/0/cidrs/0", c))
for c, why in CIDR_BAD:
    bad("CIDR refused (%s): %s" % (why, c), "CONFIG_ITEM", mut(EGRESS, "/body/internal_repos/0/cidrs/0", c),
        "E_SCHEMA", "/body/internal_repos/0/cidrs/0")
bad("CIDR: the second repo's second CIDR", "CONFIG_ITEM", mut(EGRESS, "/body/internal_repos/1/cidrs/1", "2001:db8::/48"),
    "E_SCHEMA", "/body/internal_repos/1/cidrs/1")

# 5. a read-only script runs unprivileged (7.1)
ok("TASK read-only script, unprivileged", "TASK", TASK)
ok("TASK change script as system", "TASK", muts(TASK, ("/run_as", "system"), ("/risk", "change")))
ok("TASK privileged script as system", "TASK", muts(TASK, ("/run_as", "system"), ("/risk", "privileged")))
ok("TASK read-only builtin (no run_as)", "TASK", TASK_BUILTIN)
bad("TASK read-only script as system", "TASK", mut(TASK, "/run_as", "system"), "E_TASK_INVALID", "/run_as")
bad("TASK read-only root script with a sandbox is still invalid", "TASK",
    muts(TASK, ("/run_as", "system"), ("/sandbox", {"NoNewPrivileges": True})), "E_TASK_INVALID", "/run_as")
bad("TASK invalid pattern and read-only as system: params come first", "TASK",
    muts(TASK, ("/run_as", "system"), ("/params/mount/pattern", "(?=x)")), "E_SCHEMA", "/params/mount/pattern")

# 6. RESULT raw output caps (5.4.3, 13): stdout + stderr <= 768 KiB raw, structured <= 256 KiB (JCS bytes)
K = 1024
ok("RESULT ordinary output", "RESULT", RESULT)
ok("RESULT stdout + stderr exactly 768 KiB", "RESULT", RESULT, {"/stdout": ["x", 512 * K], "/stderr": ["y", 256 * K]})
bad("RESULT stdout + stderr one byte over, stdout larger", "RESULT", RESULT, "E_TOO_LARGE", "/stdout",
    {"/stdout": ["x", 512 * K + 1], "/stderr": ["y", 256 * K]})
bad("RESULT one byte over, stderr larger", "RESULT", RESULT, "E_TOO_LARGE", "/stderr", {"/stdout": ["x", 256 * K], "/stderr": ["y", 512 * K + 1]})
bad("RESULT one byte over, equal halves: stderr (JCS order)", "RESULT", mut(RESULT, "/stderr", "z"), "E_TOO_LARGE", "/stderr",
    {"/stdout": ["x", 384 * K], "/stderr": ["y", 384 * K + 1]})
ok("RESULT 300,000 U+FFFD in stdout (900,000 UTF-8 bytes, at least 300,000 raw)", "RESULT", RESULT, {"/stdout": ["\ufffd", 300000]})
bad("RESULT 786,433 multibyte characters (each at least 2 raw bytes)", "RESULT", RESULT, "E_TOO_LARGE", "/stdout",
    {"/stdout": ["é", 393217]})
ok("RESULT structured exactly 256 KiB in JCS", "RESULT", mut(RESULT, "/structured", {"d": ""}), {"/structured/d": ["x", 256 * K - 8]})
bad("RESULT structured one byte over 256 KiB", "RESULT", mut(RESULT, "/structured", {"d": ""}), "E_TOO_LARGE", "/structured",
    {"/structured/d": ["x", 256 * K - 7]})
bad("RESULT structured counted with JCS escapes (control characters as \\u00xx)", "RESULT", mut(RESULT, "/structured", {"d": ""}),
    "E_TOO_LARGE", "/structured", {"/structured/d": ["\u0001", 44000]})
bad("RESULT output and structured both over: output first (stderr, stdout before structured)", "RESULT", mut(RESULT, "/structured", {"d": ""}),
    "E_TOO_LARGE", "/stdout", {"/stdout": ["x", 800 * K], "/structured/d": ["x", 300 * K]})
ok("RESULT failed without structured, output at the cap", "RESULT",
   muts(RESULT, ("/state", "failed"), ("/structured", DEL), ("/reboot_required", DEL), ("/exit_code", 1), ("/stdout", "")),
   {"/stderr": ["e", 768 * K]})

# N112: structured at most 15 containers deep (one level inside the payload, whose limit is 16)
def deep_obj(n, leaf="x"):
    v = leaf
    for _ in range(n):
        v = {"a": v}
    return v
ok("N112 structured 15 objects deep (payload 16): accepted", "RESULT", mut(RESULT, "/structured", deep_obj(15)))
ok("N112 structured 15 deep built in memory (one object + 14 arrays)", "RESULT", mut(RESULT, "/structured", {"d": "x"}), nest={"/structured/d": 14})
bad("N112 structured 16 deep (in memory: the executor's parsed result.json): E_NONCANONICAL", "RESULT", mut(RESULT, "/structured", {"d": "x"}),
    "E_NONCANONICAL", "/structured", nest={"/structured/d": 15})
bad("N112 structured too deep and too large: depth first", "RESULT", mut(RESULT, "/structured", {"d": "", "e": "x"}),
    "E_NONCANONICAL", "/structured", fill={"/structured/d": ["x", 300 * K]}, nest={"/structured/e": 15})
bad("N112 output over the cap before structured's depth (stdout before structured)", "RESULT", mut(RESULT, "/structured", {"d": "x"}),
    "E_TOO_LARGE", "/stdout", fill={"/stdout": ["x", 800 * K]}, nest={"/structured/d": 15})
ok("N112 payload bytes 16 deep through Validate: accepted", "RESULT", mut(RESULT, "/structured", deep_obj(15)), via="validate")
bad("N112 payload bytes 17 deep through Validate: refused by the strict parse", "RESULT", mut(RESULT, "/structured", deep_obj(16)),
    "E_NONCANONICAL", "", via="validate")

# the executor-side mirror (semantic.CheckStructured): depth first, then size
assert ref.check_structured(deep_obj(15)) is None
assert ref.check_structured(deep_obj(16)) == "depth"
assert ref.check_structured({"d": "x" * (256 * K)}) == "size"
assert ref.check_structured({"d": "x" * (256 * K), "e": deep_obj(15)}) == "depth"

# other types: no semantic checks
ok("CANCEL: no semantic checks", "CANCEL", {"device_id": U(1), "job_ids": [U(100)], "issued_at": T0})


def apply_fill(p, fill):
    for ptr, (text, n) in (fill or {}).items():
        p = mut(p, ptr, text * n)
    return p


def apply_nest(p, nest):
    for ptr, n in (nest or {}).items():
        parts = [x.replace("~1", "/").replace("~0", "~") for x in ptr.split("/")[1:]]
        cur = p
        for x in parts[:-1]:
            cur = cur[int(x)] if isinstance(cur, list) else cur[x]
        v = cur[parts[-1]]
        for _ in range(n):
            v = [v]
        p = mut(p, ptr, v)
    return p


cases, names = [], set()
for name, typ, payload, kw, (code, path) in C:
    assert name not in names, name
    names.add(name)
    fill, nest, via = kw.get("fill"), kw.get("nest"), kw.get("via")
    full = apply_nest(apply_fill(payload, fill), nest)
    if via == "validate":
        got = ref.payload_check(typ, full, schemas.validate)
    else:
        s = schemas.validate(typ, full)
        if s != {"code": "", "path": ""}:
            sys.exit("semgen: payload of %r fails the schema: %s" % (name, s))
        got = ref.semantic_check(typ, full)
    if got != {"code": code, "path": path}:
        sys.exit("semgen: ref.semantic_check disagrees on %r: want %s %s, got %s" % (name, code, path, got))
    case = {"name": name, "input": {"type": typ, "payload": payload}, "expect": {"code": code, "path": path}}
    if fill:
        case["input"]["fill"] = fill
    if nest:
        case["input"]["nest"] = nest
    if via:
        case["input"]["via"] = via
    cases.append(case)

os.makedirs(OUT, exist_ok=True)
with open(os.path.join(OUT, "semantic.json"), "w", newline="\n") as f:
    json.dump({"set": "semantic", "spec": "LLD Common v0.23 4.5 step 6 (R203, N78): key IDs, approver key IDs, RE2, private CIDRs, "
               "read-only scripts unprivileged, RESULT output caps",
               "fill": "input.fill maps a JSON pointer to [text, n]; set the member to text repeated n times before checking",
               "nest": "input.nest maps a JSON pointer to n; wrap the member in n arrays in memory, after fill",
               "via": "input.via = validate: run the payload bytes through semantic.Validate (strict parse, schema, semantic)",
               "cases": cases}, f, indent=1, sort_keys=True)
print("semantic: %d cases" % len(cases))
