# SPDX-License-Identifier: AGPL-3.0-only
# Repository: https://github.com/OldNGrumpy/ManageMyPrem
"""Reference semantics for the MMP contract rules, written from the text of LLD Common v0.9 / Server v0.6
(not from the Go code). Used by gen.py to produce testvectors/*.json; the Go checker in ../go implements the
same rules separately and must agree."""
import hashlib, json, posixpath, re
from urllib.parse import urlsplit, unquote

# ---------------------------------------------------------------- risk (Common 7.1, 7.3)
RISK = ["read-only", "change", "privileged"]
BUILTIN_MIN = {"inventory.collect": "read-only", "wua.scan": "read-only", "pkg.list_updates": "read-only",
               "logs.collect": "read-only", "health.collect": "read-only", "service.restart": "change",
               "wua.install": "change", "pkg.upgrade": "change", "system.reboot": "change",
               "client.update": "privileged", "pkg.install": "privileged", "pkg.remove": "privileged",
               "repo.add": "privileged", "winget.upgrade": "privileged"}

def rmax(*rs): return RISK[max(RISK.index(r) for r in rs)]

def effective_risk(t):
    """t: kind, action?, declared, run_as, sandbox_restricted, sandbox_enforceable, network, reboot,
    policy_floor?, exception (bool: risk_exceptions entry for this task ID + digest), history?"""
    if t["kind"] == "script" and t["declared"] == "read-only" and t["run_as"] == "system":
        return {"error": "E_TASK_INVALID"}
    # V5 (decided 16 Nov): a risk_exceptions entry only applies to root scripts; ignored otherwise
    if not (t["kind"] == "script" and t["run_as"] == "system"):
        t = dict(t, exception=False)
    if t["kind"] == "builtin":
        floor = BUILTIN_MIN[t["action"]]
    else:
        floor = "read-only"
        if t["run_as"] == "system":
            floor = "privileged"
            if t.get("exception"):
                floor = "change"
            elif t.get("sandbox_enforceable") and t.get("sandbox_restricted"):
                floor = "change"
        if t.get("network", "none") != "none" or t.get("reboot", "never") != "never":
            floor = "privileged"
    r = rmax(t["declared"], floor)
    if t.get("policy_floor"):
        r = rmax(r, t["policy_floor"])
    if not t.get("exception") and t.get("history"):
        r = rmax(r, t["history"])
    return {"risk": r}

# ---------------------------------------------------------------- URL prefix (Common 5.4.2, R139)
UNRESERVED = re.compile(r"%(2[dDeE]|3[0-9]|[46][1-9a-fA-F]|[57][0-9aA]|5[fF]|7[eE])")

def _norm(u):
    if any(ord(c) > 127 for c in u):
        return None, "non-ASCII (hosts and paths must be ASCII; punycode for IDNs)"
    p = urlsplit(u)
    # only the PATH is checked for encoded separators: signed download URLs (GitHub release assets) carry
    # %2F in the query (X-Amz-Credential), and the query is ignored for matching (finding V3)
    if any(c in p.path for c in "\\\x00") or re.search(r"%(2f|2F|5c|5C|00)", p.path):
        return None, "forbidden character"
    if p.scheme != "https": return None, "not https"
    if p.username is not None or p.password is not None or "@" in p.netloc: return None, "userinfo"
    if p.fragment or u.endswith("#"): return None, "fragment"
    host = (p.hostname or "").lower()
    if not host: return None, "no host"
    try:
        port = p.port or 443
    except ValueError:
        return None, "bad port"
    path = UNRESERVED.sub(lambda m: chr(int(m.group(1), 16)), p.path or "/")
    # RFC 3986 5.2.4 dot-segment removal; duplicate slashes kept
    out = []
    segs = path.split("/")
    for i, s in enumerate(segs):
        if s == ".":
            if i == len(segs) - 1: out.append("")
            continue
        if s == "..":
            if len(out) > 1: out.pop()
            if i == len(segs) - 1: out.append("")
            continue
        out.append(s)
    path = "/".join(out) or "/"
    if not path.startswith("/"): path = "/" + path
    return (host, port, path), None

def match_prefix(url, prefix):
    u, err = _norm(url)
    if err: return {"match": False, "reason": "url: " + err}
    pr, err = _norm(prefix)
    if err: return {"match": False, "reason": "prefix: " + err}
    if u[0] != pr[0] or u[1] != pr[1]: return {"match": False, "reason": "authority"}
    up, pp = u[2], pr[2]
    if pp.endswith("/"):
        ok = up.startswith(pp)
    else:
        ok = up == pp or up.startswith(pp + "/")
    return {"match": ok, "reason": "path" if not ok else "ok"}

# ---------------------------------------------------------------- revocations (Common 5.7, R128, R142)
SINGLE_SIGNER_KINDS = {"task_digest", "config_digest"}

def apply_revocations(state, envs):
    """state: held_seq, trusted (signer IDs), union; envs delivered in order. Returns per-envelope results and final state."""
    held, trusted, union = state["held_seq"], set(state["trusted"]), set(state["union"])
    head = state.get("head_digest")   # N28: object digest of the newest revocation held (None before any)
    threshold = state.get("catalog_threshold", 2)
    res = []
    for e in envs:
        # C2 (decided 16 Nov): one trusted catalog signer may revoke single task/config digests only;
        # task_id, approver_key, standing_id and every checkpoint need the catalog threshold, or the trust root.
        valid = len(set(e["signers"]) & trusted)   # distinct, currently trusted
        if e.get("recovery"):
            # N37: a recovery set needs the trust root; catalog signatures don't count. Shape checked locally.
            if not e.get("trust_root"): res.append("E_SIG_THRESHOLD"); continue
            if not (e.get("checkpoint") and e.get("part") == 1 and e.get("parts") == 1 and e.get("checkpoint_base") == 0):
                res.append("E_SCHEMA"); continue
        single_ok = (not e.get("checkpoint")) and all(i.split(":", 1)[0] in SINGLE_SIGNER_KINDS for i in e["items"])
        need = 1 if single_ok else threshold
        if not e.get("trust_root") and valid < need:
            res.append("E_SIG_THRESHOLD"); continue
        if e.get("checkpoint"):
            base = e.get("checkpoint_base", 0)
            if e["seq"] <= held: res.append("E_VERSION_ROLLBACK"); continue
            if held < base: res.append("E_REVOCATION_GAP"); continue
            if e.get("recovery") and not recovery_head_ok(e): res.append("E_SCHEMA"); continue   # N34, N39, N246
            held = e["seq"]; union |= set(e["items"]); head = e.get("head_digest"); res.append("accepted"); continue
        if e["seq"] <= held: res.append("E_VERSION_ROLLBACK"); continue
        if e["seq"] != held + 1: res.append("E_REVOCATION_GAP"); continue
        if e.get("prev_digest") != head: res.append("E_REVOCATION_FORK"); continue      # N28 chain
        held = e["seq"]; union |= set(e["items"]); head = e.get("digest"); res.append("accepted")
    out = {"results": res, "held_seq": held, "union": sorted(union)}
    if "head_digest" in state: out["head_digest"] = head
    return out

# ---------------------------------------------------------------- checkpoint sets and delivery (N7, N8)
# A checkpoint set (N8 identity: checkpoint_set + part) is complete: part 1 has checkpoint_base 0, part k > 1 has the
# seq of part k-1, and the union of its parts is every item revoked up to the last part's seq. Sets are listed in
# creation order; the newest one wins even when an older set ends at the same seq (a re-signed set).
def check_set(cs):
    """Raises ValueError unless cs is a well-formed complete set."""
    parts, prev = cs["parts"], 0
    if not parts: raise ValueError(f"{cs['id']}: no parts")
    for k, p in enumerate(parts, 1):
        if p["part"] != k or p["parts"] != len(parts) or p["checkpoint_base"] != prev or p["seq"] <= prev:
            raise ValueError(f"{cs['id']}: part {k} breaks the chain")
        prev = p["seq"]

def check_coverage(cs, ordinary):
    """N19 (review 5 #2): the executor advances held after every part, so every prefix of a set must be a complete
    checkpoint on its own. For each part k: the union of parts 1..k contains every item of every ordinary revocation
    with seq <= part k's seq ("missing"), and part k holds no item never revoked ("unknown") or first revoked
    after its seq ("early"). Items repeated in a later part are allowed. Raises ValueError("<id>: part <k> <reason> <item>")."""
    first = {}
    for r in ordinary:
        for it in r["items"]:
            first[it] = min(first.get(it, r["seq"]), r["seq"])
    union = set()
    for k, p in enumerate(cs["parts"], 1):
        union |= set(p["items"])
        need = sorted(it for it, s in first.items() if s <= p["seq"] and it not in union)
        if need: raise ValueError(f"{cs['id']}: part {k} missing {need[0]}")
        unknown = sorted(it for it in p["items"] if it not in first)
        if unknown: raise ValueError(f"{cs['id']}: part {k} unknown {unknown[0]}")
        early = sorted(it for it in p["items"] if first[it] > p["seq"])
        if early: raise ValueError(f"{cs['id']}: part {k} early {early[0]}")

def coverage_result(cs, ordinary):
    """Vector form of check_set + check_coverage: {ok, part, reason} (part and reason null when ok)."""
    try:
        check_set(cs)
    except ValueError:
        return {"ok": False, "part": None, "reason": "chain"}
    try:
        check_coverage(cs, ordinary)
    except ValueError as e:
        w = str(e).split()
        return {"ok": False, "part": int(w[2]), "reason": w[3]}
    return {"ok": True, "part": None, "reason": None}

def c2_ok(e, signers, threshold, checkpoint=False):
    """C2 signer rule against one policy's catalog signers and threshold."""
    if e.get("trust_root"): return True
    valid = len(set(e["signers"]) & set(signers))
    single_ok = (not checkpoint) and all(i.split(":", 1)[0] in SINGLE_SIGNER_KINDS for i in e["items"])
    return valid >= (1 if single_ok else threshold)

RECOVERY_DOMAIN = b"MMP-RECOVERY-HEAD-v1\x00"
def recovery_head_ok(part):
    """N246: a recovery part's head_digest must be recovery_head_payload over its signed payload (vector member
    "payload", the JSON text as signed). The executor, the server's import and verify_checkpoint_source all use this one
    check; a part without a payload never matches."""
    raw = part.get("payload")
    if raw is None: return False
    return recovery_head_payload(raw).get("head") == part.get("head_digest")

def recovery_agreement(raw):
    """N246: one signed recovery part (raw payload text with its head_digest) through the executor's install
    (apply_revocations on an empty device) and through verify_checkpoint_source (a recovery draft with no baseline and
    no source). Both must give the same answer: "accepted", or "E_SCHEMA" for a head that isn't its recovery head. The
    server's import runs the executor's check. Returns {"executor": ..., "source": ...}."""
    pl = json.loads(raw)
    part = dict(seq=pl["revocation_seq"], part=pl["part"], parts=pl["parts"], checkpoint_base=pl["checkpoint_base"],
                items=[f"{i['kind']}:{i['ref']}" for i in pl["items"]], head_digest=pl.get("head_digest"), payload=raw)
    e = dict(part, checkpoint=True, recovery=True, checkpoint_set=pl["checkpoint_set"], signers=[], trust_root=True)
    ex = apply_revocations(dict(held_seq=0, trusted=[], union=[], catalog_threshold=1), [e])["results"][0]
    src = verify_checkpoint_source(dict(policies=[dict(version=1, catalog_signers=[], threshold=1, trust_root_signed=True)],
                                        baseline=None, source=[], draft=dict(id=pl["checkpoint_set"], parts=[part], recovery=True)))
    sv = "accepted" if src["ok"] else ("E_SCHEMA" if src["reason"] == "draft_head" else src["reason"])
    return {"executor": ex, "source": sv}

def recovery_head_payload(raw):
    """N39: the recovery head over the real signed payload: 'sha256:' + SHA-256 of 'MMP-RECOVERY-HEAD-v1' + NUL +
    the JCS form of the payload with only head_digest removed (every other member exactly as signed). raw is the
    payload JSON text. Returns {"head": ...} or {"error": "E_NONCANONICAL" | "E_SCHEMA"}. Duplicate members and
    floats are refused like any signed payload (L1); a payload that isn't an object is E_SCHEMA. Plain-ASCII
    payloads, so sorted json.dumps is JCS here."""
    def no_dups(pairs):
        keys = [k for k, _ in pairs]
        if len(keys) != len(set(keys)): raise ValueError("duplicate")
        return dict(pairs)
    try: pl = json.loads(raw, object_pairs_hook=no_dups, parse_float=lambda x: (_ for _ in ()).throw(ValueError("float")))
    except ValueError: return {"error": "E_NONCANONICAL"}
    if not isinstance(pl, dict): return {"error": "E_SCHEMA"}
    pl.pop("head_digest", None)
    body = json.dumps(pl, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return {"head": "sha256:" + hashlib.sha256(RECOVERY_DOMAIN + body).hexdigest()}

def journal_hash(prev, kind, ref, digest):
    """N28: an mmp-sign journal entry's hash: SHA-256 (hex) of 'prev|kind|ref|digest'; prev is "" for the first entry."""
    return hashlib.sha256(f"{prev}|{kind}|{ref}|{digest}".encode()).hexdigest()

def journal_entries(items):
    """Builds a well-formed journal from [(kind, ref, digest)] (for the generator)."""
    out, prev = [], ""
    for kind, ref, digest in items:
        h = journal_hash(prev, kind, ref, digest)
        out.append({"kind": kind, "ref": ref, "digest": digest, "prev": prev, "hash": h}); prev = h
    return out

def verify_checkpoint_source(inp):
    """What mmp-sign checks before it signs a new checkpoint set (N24, review 6 #1; N28; N29; N31-N33, review 7).
    Historical authority comes from the POLICY chain (verified from the trust root), an anchored baseline (the newest
    earlier set) and the ordinary revocations above it, each checked under the policy version recorded at its import.
    Returns {ok, reason, at, tail} and, for a recovery draft, also {declared, gaps}.
    inp: policies [{version, catalog_signers, threshold, trust_root_signed, checkpoint_anchor?}] in chain order;
         baseline null | {policy_version, set {id, parts [{part, parts, checkpoint_base, seq, items, signers,
         trust_root, head_digest, digest}]}}; source [{seq, items, signers, trust_root, policy_version|null, digest,
         prev_digest}] in seq order; draft {id, parts [...], recovery?} (unsigned); journal? [{kind, ref, digest, prev,
         hash}]; me? (this signer's key ID); journal_start? (first seq the journal covers); keystore? {count, head};
         restore_confirmed?; max_reported_seq? (highest seq any device reported; recovery drafts)."""
    bad = lambda r, a=None: {"ok": False, "reason": r, "at": a, "tail": None}
    pol = {}
    for i, p in enumerate(inp["policies"], 1):
        if p["version"] != i or not p.get("trust_root_signed"): return bad("chain", p["version"])
        pol[p["version"]] = p
    cur = pol[len(pol)]
    # N28 journal integrity first (the anchor check below may rely on it); N33 second copy of the head
    journal = inp.get("journal", [])
    prev = ""
    for i, j in enumerate(journal):
        if j["prev"] != prev or j["hash"] != journal_hash(prev, j["kind"], j["ref"], j["digest"]): return bad("journal_corrupt", i)
        prev = j["hash"]
    ks = inp.get("keystore")
    if ks is not None and not inp.get("restore_confirmed"):
        if len(journal) < ks["count"] or (ks["count"] > 0 and journal[ks["count"] - 1]["hash"] != ks["head"]):
            return bad("journal_rolled_back", len(journal))
    jparts = {j["ref"]: j["digest"] for j in journal if j["kind"] == "checkpoint"}
    jrevs = {int(j["ref"]): j["digest"] for j in journal if j["kind"] == "revocation"}
    base_end, base_pv, revoked = 0, 1, []
    b = inp.get("baseline")
    if b is not None:
        recovered = b["policy_version"] is None      # N35: came back only from devices, no import record
        if not recovered and b["policy_version"] not in pol: return bad("policy_record", "baseline")
        try: check_set(b["set"])
        except ValueError: return bad("baseline_chain")
        bparts = b["set"]["parts"]
        for p in bparts:
            if p.get("recovery"):   # N36-N38: a recovery set as baseline: trust root, its shape, its head
                if not p.get("trust_root"): return bad("baseline_sig", p["part"])
                if len(bparts) != 1 or p["checkpoint_base"] != 0: return bad("baseline_chain")
                if not recovery_head_ok(p): return bad("baseline_head", p["part"])        # N246
            elif not recovered:
                bp = pol[b["policy_version"]]
                if not c2_ok(p, bp["catalog_signers"], bp["threshold"], checkpoint=True): return bad("baseline_sig", p["part"])
            revoked.append({"seq": p["seq"], "items": p["items"]})
        # N31: something independent must vouch for the baseline itself
        last = bparts[-1]
        anchored = any(
            (a := pol[v].get("checkpoint_anchor")) is not None and a["set_id"] == b["set"]["id"]
            and a["parts"] == [p["digest"] for p in bparts] and a["last_seq"] == last["seq"] and a["head_digest"] == last["head_digest"]
            for v in range(1, len(pol) + 1))      # any anchor in the verified chain: the trust root signed it
        anchored = anchored or all(c2_ok(p, cur["catalog_signers"], cur["threshold"], checkpoint=True) for p in bparts)
        if not recovered:   # N35: the journal route needs the signature check under the recorded policy
            anchored = anchored or all(jparts.get(f"{b['set']['id']}/{p['part']}") == p["digest"] for p in bparts)
        if not anchored: return bad("baseline_unanchored")
        base_end, base_pv = last["seq"], (b["policy_version"] or 1)
    d = inp["draft"]
    recovery = bool(d.get("recovery"))
    known = {p["seq"]: p["head_digest"] for p in b["set"]["parts"]} if b is not None else {}   # seq -> revocation digest
    head = known.get(base_end)
    expect, last_pv, gaps = base_end + 1, base_pv, []
    recs = [r["policy_version"] for r in inp["source"]]
    for k, r in enumerate(inp["source"]):
        if r["seq"] != expect:
            # N32: a declared recovery set may span gaps that couldn't be filled; the chain restarts after a gap
            if not recovery or r["seq"] < expect: return bad("gap", expect)
            gaps += list(range(expect, r["seq"])); head = r["prev_digest"]
        if r["prev_digest"] != head: return bad("fork", r["seq"])                          # N28 chain
        pv = r["policy_version"]
        if pv is None:
            # N29: recovered from devices, no import record: C2 under some policy between the surrounding records
            hi = next((v for v in recs[k + 1:] if v is not None), len(pol))
            if hi not in pol or hi < last_pv: return bad("policy_record", r["seq"])
            if not any(c2_ok(r, pol[v]["catalog_signers"], pol[v]["threshold"]) for v in range(last_pv, hi + 1)):
                return bad("source_sig", r["seq"])
        else:
            if pv not in pol or pv < last_pv: return bad("policy_record", r["seq"])
            if not c2_ok(r, pol[pv]["catalog_signers"], pol[pv]["threshold"]): return bad("source_sig", r["seq"])
            last_pv = pv
        revoked.append({"seq": r["seq"], "items": r["items"]})
        expect, head = r["seq"] + 1, r["digest"]
        known[r["seq"]] = r["digest"]
    end = expect - 1
    declared = None
    if recovery:
        # N32: one part based on 0, above every seq any device reported, holding everything known; extra items are
        # declared and listed in the review; its head is its own digest (the chain restarts there)
        ps = d["parts"]
        if len(ps) != 1 or ps[0]["part"] != 1 or ps[0]["parts"] != 1 or ps[0]["checkpoint_base"] != 0: return bad("recovery_shape")
        if ps[0]["seq"] <= max(end, inp.get("max_reported_seq", 0)): return bad("recovery_seq", ps[0]["seq"])
        have, knownitems = set(ps[0]["items"]), set(i for r in revoked for i in r["items"])
        miss = sorted(knownitems - have)
        if miss: return bad("prefix_missing", 1)
        if not recovery_head_ok(ps[0]): return bad("draft_head", 1)                            # N34, N246
        declared = sorted(have - knownitems)
    else:
        try: check_set(d)
        except ValueError: return bad("draft_chain")
        if d["parts"][-1]["seq"] != end: return bad("draft_end", d["parts"][-1]["seq"])
        cov = coverage_result(d, revoked)
        if not cov["ok"]: return bad("prefix_" + cov["reason"], cov["part"])
        for p in d["parts"]:
            if p.get("head_digest") != known.get(p["seq"], "?"): return bad("draft_head", p["part"])
    # N40: reach the latest anchor in the chain, and agree with it when the baseline is older
    anchors = [pol[v]["checkpoint_anchor"] for v in pol if pol[v].get("checkpoint_anchor")]
    if anchors:
        L = max(anchors, key=lambda a: a["last_seq"])
        dend = d["parts"][-1]["seq"]
        if dend < L["last_seq"]: return bad("anchor_not_reached", L["last_seq"])
        is_L = b is not None and b["set"]["id"] == L["set_id"] and [p["digest"] for p in b["set"]["parts"]] == L["parts"]
        if not is_L and L["last_seq"] in known and known[L["last_seq"]] != L["head_digest"]:
            return bad("anchor_mismatch", L["last_seq"])
    # N28 journal content: nothing it signed above the end, nothing different
    bpd = {f"{b['set']['id']}/{p['part']}": p["digest"] for p in b["set"]["parts"]} if b is not None else {}
    for q, dg in jrevs.items():
        if q > end: return bad("journal_ahead", q)
        if q in known and known[q] != dg: return bad("journal_mismatch", q)
    for ref_, dg in jparts.items():
        if ref_ in bpd and bpd[ref_] != dg: return bad("journal_mismatch", ref_)
    # N33: everything in the presented history carrying this signer's key must be in the journal
    me, start = inp.get("me"), inp.get("journal_start", 0)
    if me is not None:
        if b is not None:
            for p in b["set"]["parts"]:
                ref_ = f"{b['set']['id']}/{p['part']}"
                if me in p["signers"] and p["seq"] >= start and ref_ not in jparts: return bad("journal_missing", ref_)
        for r in inp["source"]:
            if me in r["signers"] and r["seq"] >= start and r["seq"] not in jrevs: return bad("journal_missing", r["seq"])
    # the tail only the review can vouch for: source seqs after the last one signed by a current signer or the root
    cs = set(cur["catalog_signers"])
    last_ok = base_end
    for r in inp["source"]:
        if r.get("trust_root") or set(r["signers"]) & cs: last_ok = r["seq"]
    out = {"ok": True, "reason": None, "at": None, "tail": [r["seq"] for r in inp["source"] if r["seq"] > last_ok]}
    if recovery: out.update(declared=declared, gaps=gaps)
    return out

def verify_historical(inp):
    """N41: the server's historical import of one envelope from `mmp-sign export-history`, separate from live imports.
    inp: policies (verified chain, as for verify_checkpoint_source); prev null | {seq, digest, policy_version|null}
    (stored predecessor); next null | {seq, prev_digest, policy_version|null} (stored successor); rev {seq, items,
    signers, trust_root, digest, prev_digest}. Returns {ok, reason, at, review}: review true when nothing stored follows
    it (end of history: accepted only through the review). Stored as policy_version null, like a device-recovered one."""
    bad = lambda r, a=None: {"ok": False, "reason": r, "at": a, "review": None}
    pol = {}
    for i, p in enumerate(inp["policies"], 1):
        if p["version"] != i or not p.get("trust_root_signed"): return bad("chain", p["version"])
        pol[p["version"]] = p
    r, prv, nxt = inp["rev"], inp.get("prev"), inp.get("next")
    if r["seq"] == 1:
        if r["prev_digest"] is not None: return bad("fork_prev", 1)
    else:
        if prv is None or prv["seq"] != r["seq"] - 1: return bad("no_predecessor", r["seq"] - 1)
        if prv["digest"] != r["prev_digest"]: return bad("fork_prev", r["seq"])
    if nxt is not None and (nxt["seq"] != r["seq"] + 1 or nxt["prev_digest"] != r["digest"]): return bad("fork_next", r["seq"])
    for v in pol:
        a = pol[v].get("checkpoint_anchor")
        if a and a["last_seq"] == r["seq"] and a["head_digest"] != r["digest"]: return bad("anchor_mismatch", r["seq"])
    lo = (prv or {}).get("policy_version") or 1
    hi = (nxt or {}).get("policy_version") or len(pol)
    if hi < lo or not any(c2_ok(r, pol[v]["catalog_signers"], pol[v]["threshold"]) for v in range(lo, hi + 1)):
        return bad("source_sig", r["seq"])
    return {"ok": True, "reason": None, "at": None, "review": nxt is None}

def ref_id(e): return f"set:{e['checkpoint_set']}/part:{e['part']}" if e.get("checkpoint") else f"rev:{e['seq']}"

def server_revocation_delivery(held, newest, ordinary, max_n=0):
    """N7: what the server sends a device holding `held`. newest: the newest checkpoint set or None; ordinary: the
    ordinary revocations (seq 1..current) in order. Returns the refs (ref_id) in order, at most max_n (0 = no limit)."""
    out, after = [], held
    if newest is not None:
        check_set(newest); check_coverage(newest, ordinary)
        last = newest["parts"][-1]["seq"]
        if held < last:
            start = next(i for i, p in enumerate(newest["parts"]) if p["checkpoint_base"] <= held < p["seq"])
            out += [f"set:{newest['id']}/part:{p['part']}" for p in newest["parts"][start:]]
            after = last
    out += [f"rev:{r['seq']}" for r in ordinary if r["seq"] > after]
    return out[:max_n] if max_n else out

def envelopes_by_id(server):
    """Every envelope the server holds, as apply_revocations takes them, keyed by ref_id."""
    env = {}
    for cs in server["checkpoint_sets"]:
        for p in cs["parts"]:
            e = dict(p, checkpoint=True, checkpoint_set=cs["id"])
            env[ref_id(e)] = e
    for r in server["revocations"]:
        env[ref_id(r)] = r
    return env

def simulate_delivery(device, server, max_n=0, cap=20):
    """Rounds of GET /v1/work: the server sends server_revocation_delivery(held), the device applies them in order
    (apply_revocations). Stops when nothing is sent, or when a round makes no progress (stalled: true), or at cap."""
    env = envelopes_by_id(server)
    newest = server["checkpoint_sets"][-1] if server["checkpoint_sets"] else None
    state, rounds, stalled = dict(device), [], False
    for _ in range(cap):
        sent = server_revocation_delivery(state["held_seq"], newest, server["revocations"], max_n)
        if not sent: break
        r = apply_revocations(state, [env[i] for i in sent])
        rounds.append({"held_before": state["held_seq"], "sent": sent, "results": r["results"]})
        progressed = r["held_seq"] != state["held_seq"]
        state = dict(state, held_seq=r["held_seq"], union=r["union"])
        if not progressed: stalled = True; break
    else:
        stalled = bool(server_revocation_delivery(state["held_seq"], newest, server["revocations"], max_n))
    return {"rounds": rounds, "held_seq": state["held_seq"], "union": sorted(state["union"]), "stalled": stalled}

# ---------------------------------------------------------------- LOGBATCH ingestion (Server 5.6, R129, R147)
def ingest_logbatches(state, batches):
    stored = dict(state["stored"]); retired = state["retired_seq"]; res = []
    for b in batches:
        s, d = b["seq"], b["digest"]
        if not b.get("sig_ok", True): res.append("rejected"); continue
        if s <= retired: res.append("expired"); continue
        if str(s) in stored:
            res.append("duplicate" if stored[str(s)] == d else "rejected_conflict"); continue
        stored[str(s)] = d; res.append("stored")
    seqs = sorted(int(k) for k in stored)
    # V6 (decided 16 Nov): count from just above the retention boundary (or batch 1), not from the lowest stored
    gaps = [g for g in range(retired + 1, seqs[-1]) if str(g) not in stored] if seqs else []
    return {"results": res, "acked": [b["seq"] for b, r in zip(batches, res) if r in ("stored", "duplicate", "expired")], "gaps": gaps}

# ---------------------------------------------------------------- INVENTORY ingestion (Common 5.13, R139)
def ingest_inventory(state, items):
    cur = state["stored_seq"]; hist = dict(state["history"]); res = []
    for it in items:
        s, d = it["seq"], it["digest"]
        if str(s) in hist:
            res.append("duplicate" if hist[str(s)] == d else "rejected_conflict"); continue
        if it["kind"] == "full" and s > cur:
            cur = s; hist[str(s)] = d; res.append("replaced"); continue
        if it["kind"] == "delta" and it.get("base_seq") == cur and s > cur:
            cur = s; hist[str(s)] = d; res.append("applied"); continue
        res.append("need_full")
    return {"results": res, "stored_seq": cur}

# ---------------------------------------------------------------- catalog delivery (Common 10.1, R141, as proposed)
def server_catalog_chunk(catalog, req, budget):
    """catalog: generation, items [{digest, size}], header_size. req: held generation, pending?, after?.
    Proposed order (finding V1): header FIRST, then items in ascending digest order."""
    items = sorted(catalog["items"], key=lambda i: i["digest"])
    out, used = [], 0
    if req.get("held") == catalog["generation"]: return {"objects": []}
    resume = req.get("pending") == catalog["generation"]
    if not resume:
        out.append("HEADER"); used += catalog["header_size"]
    after = req.get("after") if resume else None
    for it in items:
        if after is not None and it["digest"] <= after: continue
        if out and used + it["size"] > budget: break
        out.append(it["digest"]); used += it["size"]
    return {"objects": out}

def client_catalog_after(active, have):
    """highest digest of the pending generation with every lower one present (None if the lowest is missing)"""
    after = None
    for d in sorted(active):
        if d in have: after = d
        else: break
    return after

# ---------------------------------------------------------------- fleet freshness reference (Server 9.7, R144)
def fleet_reference(hist, now, grace, server_clock_slack=3600, min_devices=2, key_devices=10):
    """hist: [{revision, first_seen, signed, devices}]; key_devices = devices reporting this repo key.
    Returns the reference revision, or None ("no fleet reference": fewer than min_devices on the key)."""
    if key_devices < min_devices:
        return None
    old = [h for h in hist if h["first_seen"] <= now - grace]
    if any(h["signed"] for h in hist):
        old = [h for h in old if h["signed"]]
    else:
        old = [h for h in old if h["revision"] <= now + server_clock_slack and h["devices"] >= min_devices]
    return max((h["revision"] for h in old), default=None)

def stale(device_rev, ref): return ref is not None and device_rev < ref


# ================================================================ semantic checks after the schema
# Common v0.23 4.5 step 6 (R203, N78): six checks on a schema-valid payload. semantic_check(type, payload) returns
# {"code": "", "path": ""} or the refusal code and the JSON pointer of the first failing member. Order: the
# members in JCS order, as for the schema; within a key object the public key before its key ID.
import base64 as _b64
import ipaddress as _ip


def _b64d(s):
    return _b64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _kid(prefix, raw):
    return prefix + hashlib.sha256(raw).hexdigest()[:32]


# P-256 (FIPS 186-4 D.1.2.3): y^2 = x^3 - 3x + b over GF(p)
_P = 2 ** 256 - 2 ** 224 + 2 ** 192 + 2 ** 96 - 1
_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B


def p256_on_curve(raw):
    if len(raw) != 65 or raw[0] != 4:
        return False
    x, y = int.from_bytes(raw[1:33], "big"), int.from_bytes(raw[33:], "big")
    return x < _P and y < _P and (y * y - (x * x * x - 3 * x + _B)) % _P == 0


def _key(obj, path, alg=None):
    """A key object {key_id, pub[, alg]}: the public key must be usable, then key_id = derive(pub) (Common 3)."""
    alg = obj.get("alg", alg)
    raw = _b64d(obj["pub"])
    if alg == "es256":
        if not p256_on_curve(raw):
            return path + "/pub"
        want = _kid("p256:", raw)
    else:
        want = _kid("ed25519:", raw)
    return None if obj["key_id"] == want else path + "/key_id"


def _esc(k):
    return k.replace("~", "~0").replace("/", "~1")


# ---- RE2 validity: a whitelist parser written to agree with Go regexp/syntax.Parse(s, syntax.Perl) (Go 1.24,
# Unicode 15.0.0). It models what makes Parse fail: escapes, classes, groups and flags, repetition and its
# argument, nested repeat counts (repeatIsValid, limit 1000). Not modelled: Go's size and nesting-depth limits
# (ErrLarge, ErrNestingDepth), which only patterns far longer than a task needs reach.
_UNI_CATEGORIES = set("C Cc Cf Co Cs L Ll Lm Lo Lt Lu M Mc Me Mn N Nd Nl No P Pc Pd Pe Pf Pi Po Ps S Sc Sk Sm So Z Zl Zp Zs".split())
_UNI_SCRIPTS = set("""Adlam Ahom Anatolian_Hieroglyphs Arabic Armenian Avestan Balinese Bamum Bassa_Vah Batak Bengali Bhaiksuki
Bopomofo Brahmi Braille Buginese Buhid Canadian_Aboriginal Carian Caucasian_Albanian Chakma Cham Cherokee Chorasmian Common Coptic
Cuneiform Cypriot Cypro_Minoan Cyrillic Deseret Devanagari Dives_Akuru Dogra Duployan Egyptian_Hieroglyphs Elbasan Elymaic Ethiopic
Georgian Glagolitic Gothic Grantha Greek Gujarati Gunjala_Gondi Gurmukhi Han Hangul Hanifi_Rohingya Hanunoo Hatran Hebrew Hiragana
Imperial_Aramaic Inherited Inscriptional_Pahlavi Inscriptional_Parthian Javanese Kaithi Kannada Katakana Kawi Kayah_Li Kharoshthi
Khitan_Small_Script Khmer Khojki Khudawadi Lao Latin Lepcha Limbu Linear_A Linear_B Lisu Lycian Lydian Mahajani Makasar Malayalam
Mandaic Manichaean Marchen Masaram_Gondi Medefaidrin Meetei_Mayek Mende_Kikakui Meroitic_Cursive Meroitic_Hieroglyphs Miao Modi
Mongolian Mro Multani Myanmar Nabataean Nag_Mundari Nandinagari New_Tai_Lue Newa Nko Nushu Nyiakeng_Puachue_Hmong Ogham Ol_Chiki
Old_Hungarian Old_Italic Old_North_Arabian Old_Permic Old_Persian Old_Sogdian Old_South_Arabian Old_Turkic Old_Uyghur Oriya Osage
Osmanya Pahawh_Hmong Palmyrene Pau_Cin_Hau Phags_Pa Phoenician Psalter_Pahlavi Rejang Runic Samaritan Saurashtra Sharada Shavian
Siddham SignWriting Sinhala Sogdian Sora_Sompeng Soyombo Sundanese Syloti_Nagri Syriac Tagalog Tagbanwa Tai_Le Tai_Tham Tai_Viet
Takri Tamil Tangsa Tangut Telugu Thaana Thai Tibetan Tifinagh Tirhuta Toto Ugaritic Vai Vithkuqi Wancho Warang_Citi Yezidi Yi
Zanabazar_Square""".split())
_POSIX = {n for g in "alnum alpha ascii blank cntrl digit graph lower print punct space upper word xdigit".split()
          for n in ("[:%s:]" % g, "[:^%s:]" % g)}
_PERL_CLASS = {"\\d", "\\D", "\\s", "\\S", "\\w", "\\W"}


class _Bad(Exception):
    pass


def _isalnum(c):
    return "0" <= c <= "9" or "A" <= c <= "Z" or "a" <= c <= "z"


def _unhex(c):
    if "0" <= c <= "9":
        return ord(c) - 48
    if "a" <= c <= "f":
        return ord(c) - 87
    if "A" <= c <= "F":
        return ord(c) - 55
    return -1


def _escape(t):
    """t starts with a backslash; returns (rune, rest) or raises (Go parseEscape)."""
    t = t[1:]
    if t == "":
        raise _Bad("trailing backslash")
    c, t = t[0], t[1:]
    if c in "1234567":
        if t == "" or not "0" <= t[0] <= "7":
            raise _Bad("backreference")
    if c in "01234567":
        r = ord(c) - 48
        for _ in range(2):
            if t == "" or not "0" <= t[0] <= "7":
                break
            r, t = r * 8 + ord(t[0]) - 48, t[1:]
        return r, t
    if c == "x":
        if t == "":
            raise _Bad("\\x")
        c, t = t[0], t[1:]
        if c == "{":
            n, r = 0, 0
            while True:
                if t == "":
                    raise _Bad("\\x{")
                c, t = t[0], t[1:]
                if c == "}":
                    break
                v = _unhex(c)
                if v < 0:
                    raise _Bad("\\x{")
                r = r * 16 + v
                if r > 0x10FFFF:
                    raise _Bad("\\x{")
                n += 1
            if n == 0:
                raise _Bad("\\x{}")
            return r, t
        x = _unhex(c)
        y = _unhex(t[0]) if t else -1
        t = t[1:]
        if x < 0 or y < 0:
            raise _Bad("\\x")
        return x * 16 + y, t
    if c in "afnrtv":
        return ord(c), t
    if ord(c) < 128 and not _isalnum(c):
        return ord(c), t
    raise _Bad("escape")


def _unicode_class(t):
    """t starts with \\p or \\P; returns rest or raises (Go parseUnicodeClass)."""
    rest = t[2:]
    if rest[:1] != "{":
        name, rest = rest[:1], rest[1:]
    else:
        end = t.find("}")
        if end < 0:
            raise _Bad("\\p{")
        name, rest = t[3:end], t[end + 1:]
    if name.startswith("^"):
        name = name[1:]
    if name != "Any" and name not in _UNI_CATEGORIES and name not in _UNI_SCRIPTS:
        raise _Bad("unicode class")
    return rest


def _class(s):
    """s starts with '['; returns rest or raises (Go parseClass, Perl mode)."""
    t = s[1:]
    if t[:1] == "^":
        t = t[1:]
    first = True
    while t == "" or t[0] != "]" or first:
        first = False
        if len(t) > 2 and t[0] == "[" and t[1] == ":":
            i = t.find(":]", 2)
            if i >= 0:
                if t[:i + 2] not in _POSIX:
                    raise _Bad("posix class")
                t = t[i + 2:]
                continue
        if len(t) >= 2 and t[0] == "\\" and t[1] in "pP":
            t = _unicode_class(t)
            continue
        if t[:2] in _PERL_CLASS:
            t = t[2:]
            continue
        lo, t = _class_char(t)
        if len(t) >= 2 and t[0] == "-" and t[1] != "]":
            hi, t = _class_char(t[1:])
            if hi < lo:
                raise _Bad("range")
    return t[1:]


def _class_char(t):
    if t == "":
        raise _Bad("missing ]")
    if t[0] == "\\":
        return _escape(t)
    return ord(t[0]), t[1:]


def _parse_int(s):
    """Go parseInt: (n or -1 when too big, rest) or None."""
    if s == "" or not "0" <= s[0] <= "9" or len(s) >= 2 and s[0] == "0" and "0" <= s[1] <= "9":
        return None
    i = 0
    while i < len(s) and "0" <= s[i] <= "9":
        i += 1
    n = 0
    for ch in s[:i]:
        if n >= 10 ** 8:
            n = -1
            break
        n = n * 10 + ord(ch) - 48
    return n, s[i:]


def _parse_repeat(s):
    """Go parseRepeat on s starting with '{': (min, max, rest) or None (then '{' is a literal)."""
    r = _parse_int(s[1:])
    if r is None:
        return None
    mn, s = r
    if s == "":
        return None
    if s[0] != ",":
        mx = mn
    else:
        s = s[1:]
        if s == "":
            return None
        if s[0] == "}":
            mx = -1
        else:
            r = _parse_int(s)
            if r is None:
                return None
            mx, s = r
            if mx < 0:
                mn = -1
    if s == "" or s[0] != "}":
        return None
    return mn, mx, s[1:]


def _repeat_valid(node, n):
    """Go repeatIsValid: node = (op, min, max, subs)."""
    op, mn, mx, subs = node
    if op == "repeat":
        m = mx
        if m == 0:
            return True
        if m < 0:
            m = mn
        if m > n:
            return False
        if m > 0:
            n //= m
    return all(_repeat_valid(s, n) for s in subs)


def re2_valid(s):
    """True if Go regexp.Compile(s) succeeds (see the comment above for what is modelled)."""
    try:
        _re2_parse(s)
        return True
    except _Bad:
        return False


def _re2_parse(s):
    frames = [[[], None]]          # per open group: [items, top]; top None = nothing to repeat (start, '(' or '|')
    t, last_repeat = s, False

    def push(node):
        frames[-1][0].append(node)
        frames[-1][1] = node

    while t:
        repeat = False
        c = t[0]
        if c == "(":
            if t[1:2] == "?":
                if len(t) > 4 and t[2] == "P" and t[3] == "<" or len(t) > 3 and t[2] == "<":
                    start = 3 if t[2] == "<" else 4
                    end = t.find(">")
                    if end < 0:
                        raise _Bad("named capture")
                    name = t[start:end]
                    if name == "" or not all(ch == "_" or _isalnum(ch) for ch in name):
                        raise _Bad("capture name")
                    frames.append([[], None])
                    t = t[end + 1:]
                else:
                    u, sign, saw = t[2:], 1, False
                    while True:
                        if u == "":
                            raise _Bad("perl flags")
                        ch, u = u[0], u[1:]
                        if ch in "imsU":
                            saw = True
                        elif ch == "-":
                            if sign < 0:
                                raise _Bad("perl flags")
                            sign, saw = -1, False
                        elif ch in ":)":
                            if sign < 0 and not saw:
                                raise _Bad("perl flags")
                            if ch == ":":
                                frames.append([[], None])
                            break
                        else:
                            raise _Bad("perl flags")
                    t = u
            else:
                frames.append([[], None])
                t = t[1:]
        elif c == "|":
            frames[-1][1] = None
            t = t[1:]
        elif c == ")":
            if len(frames) == 1:
                raise _Bad("unexpected )")
            items = frames.pop()[0]
            push(("group", 0, 0, items))
            t = t[1:]
        elif c in "^$.":
            push(("leaf", 0, 0, []))
            t = t[1:]
        elif c == "[":
            t = _class(t)
            push(("leaf", 0, 0, []))
        elif c in "*+?{":
            if c == "{":
                r = _parse_repeat(t)
                if r is None:
                    push(("leaf", 0, 0, []))
                    t = t[1:]
                    last_repeat = False
                    continue
                mn, mx, after = r
                if mn < 0 or mn > 1000 or mx > 1000 or mx >= 0 and mn > mx:
                    raise _Bad("repeat size")
                op = "repeat"
            else:
                mn, mx, after, op = 0, 0, t[1:], "star"
            if after[:1] == "?":
                after = after[1:]
            if last_repeat:
                raise _Bad("nested repetition")
            top = frames[-1][1]
            if top is None:
                raise _Bad("missing repeat argument")
            node = (op, mn, mx, [top])
            frames[-1][0][-1] = node
            frames[-1][1] = node
            if op == "repeat" and (mn >= 2 or mx >= 2) and not _repeat_valid(node, 1000):
                raise _Bad("repeat size")
            repeat, t = True, after
        elif c == "\\":
            if len(t) >= 2 and t[1] in "AbBz":
                push(("leaf", 0, 0, []))
                t = t[2:]
            elif len(t) >= 2 and t[1] == "C":
                raise _Bad("\\C")
            elif len(t) >= 2 and t[1] == "Q":
                lit, _, t = t[2:].partition("\\E")
                for _ch in lit:
                    push(("leaf", 0, 0, []))
            elif len(t) >= 2 and t[1] in "pP":
                t = _unicode_class(t)
                push(("leaf", 0, 0, []))
            elif t[:2] in _PERL_CLASS:
                t = t[2:]
                push(("leaf", 0, 0, []))
            else:
                _, t = _escape(t)
                push(("leaf", 0, 0, []))
        else:
            push(("leaf", 0, 0, []))
            t = t[1:]
        last_repeat = repeat
    if len(frames) != 1:
        raise _Bad("missing )")


# ---- parameter defaults against their pattern (N110): the executor's anchored matcher (Common 5.4.1)
class Unsupported(Exception):
    """A valid RE2 pattern outside the subset this reference can evaluate (Go's semantic.MatchParam handles all)."""


_RE2_SPACE = "\t\n\f\r "          # RE2 \s: no \v (Python's \s has it)


def _to_python_re(p):
    r"""Translate a pattern from a documented RE2 subset to Python re (used with re.ASCII and fullmatch): literals,
    escaped punctuation, \n \t \r \f, \d \D \w \W \s \S, '.', classes with literals, ranges and those escapes,
    groups ( ) and (?: ), '|', * + ? {n} {n,} {n,m} (also lazy), ^ $ as start/end of text. Anything else
    (flags, \p, POSIX classes, \b \A \z \Q \x, octal, named groups) raises Unsupported."""
    out, i = [], 0
    while i < len(p):
        c = p[i]
        if c == "\\":
            e = p[i + 1]
            if e in "dDwW":
                out.append("\\" + e)
            elif e == "s":
                out.append("[" + _RE2_SPACE + "]")
            elif e == "S":
                out.append("[^" + _RE2_SPACE + "]")
            elif e in "ntrf":
                out.append("\\" + e)
            elif ord(e) < 128 and not _isalnum(e):
                out.append(re.escape(e))
            else:
                raise Unsupported(p)
            i += 2
        elif c == "[":
            j = i + 1
            out.append("[")
            if p[j:j + 1] == "^":
                out.append("^")
                j += 1
            first = True
            while first or p[j] != "]":
                first = False
                ch = p[j]
                if ch == "[" and p[j + 1:j + 2] == ":":
                    raise Unsupported(p)
                if ch == "\\":
                    e = p[j + 1]
                    if e in "dDwW" or e in "ntrf":
                        out.append("\\" + e)
                    elif e == "s":
                        out.append(_RE2_SPACE)
                    elif ord(e) < 128 and not _isalnum(e):
                        out.append(re.escape(e))
                    else:
                        raise Unsupported(p)
                    j += 2
                else:
                    out.append("\\" + ch if ch in "[]" else ch)
                    j += 1
            out.append("]")
            i = j + 1
        elif c == "(":
            if p[i + 1:i + 2] == "?":
                if p[i + 2:i + 3] != ":":
                    raise Unsupported(p)
                out.append("(?:")
                i += 3
            else:
                out.append("(")
                i += 1
        elif c == "{":
            r = _parse_repeat(p[i:])
            if r is None:
                out.append("\\{")
                i += 1
            else:
                out.append(p[i:len(p) - len(r[2])])
                i = len(p) - len(r[2])
        elif c == "}":
            out.append("\\}")
            i += 1
        elif c == "^":
            out.append("\\A")
            i += 1
        elif c == "$":
            out.append("\\Z")
            i += 1
        elif c in ".*+?|)":
            out.append(c)
            i += 1
        else:
            out.append(re.escape(c))
            i += 1
    return "".join(out)


def match_param(pattern, value):
    """Mirror of semantic.MatchParam: the whole value against the whole pattern (^(?:pattern)$)."""
    if not re2_valid(pattern):
        raise ValueError("invalid RE2 pattern")
    try:
        rx = re.compile("(?:" + _to_python_re(pattern) + ")", re.ASCII)
    except re.error:
        raise Unsupported(pattern)       # valid RE2 that Python can't express this way (e.g. "^*")
    return rx.fullmatch(value) is not None


def _default_matches(spec, base):
    if "default" not in spec:
        return None
    d = spec["default"]
    if spec["type"] == "string" and "pattern" in spec:
        if not match_param(spec["pattern"], d):
            return base + "/default"
    if spec["type"] == "string_list" and "pattern" in spec.get("items", {}):
        for i, it in enumerate(d):
            if not match_param(spec["items"]["pattern"], it):
                return base + "/default/%d" % i
    return None


# ---- private CIDRs (LLD Client 9.2; ranges: N-item open point, see README)
PRIVATE_NETS = [_ip.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")]


def cidr_private(s):
    """A CIDR in canonical network form (no host bits, no zone, prefix length without leading zeros) inside one of
    PRIVATE_NETS."""
    addr, sep, bits = s.rpartition("/")
    if not sep or "%" in addr or not re.fullmatch(r"0|[1-9][0-9]{0,2}", bits):
        return False
    try:
        a = _ip.ip_address(addr)
    except ValueError:
        return False
    n = int(bits)
    if n > a.max_prefixlen:
        return False
    net = _ip.ip_network("%s/%d" % (a, n), strict=False)
    if net.network_address != a:
        return False
    return any(net.version == p.version and net.subnet_of(p) for p in PRIVATE_NETS)


# ---- RESULT output caps (Common 5.4.3, 13)
OUTPUT_CAP = 768 * 1024
STRUCTURED_CAP = 256 * 1024


def raw_lower_bound(s):
    """Fewest raw bytes that can decode to s: each U+FFFD stands for at least one raw byte (3 if it was genuine)."""
    return len(s.encode("utf-8")) - 2 * s.count("\ufffd")


def jcs_len(v):
    """Byte length of the JCS form of a parsed JSON value (ints, strings, bools, null, arrays, objects)."""
    def w(x):
        if x is None:
            return "null"
        if x is True:
            return "true"
        if x is False:
            return "false"
        if isinstance(x, int):
            return str(x)
        if isinstance(x, str):
            out = ['"']
            for ch in x:
                o = ord(ch)
                if ch == '"':
                    out.append('\\"')
                elif ch == "\\":
                    out.append("\\\\")
                elif o < 0x20:
                    out.append({8: "\\b", 9: "\\t", 10: "\\n", 12: "\\f", 13: "\\r"}.get(o, "\\u%04x" % o))
                else:
                    out.append(ch)
            out.append('"')
            return "".join(out)
        if isinstance(x, list):
            return "[" + ",".join(w(e) for e in x) + "]"
        keys = sorted(x, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(w(k) + ":" + w(x[k]) for k in keys) + "}"
    return len(w(v).encode("utf-8"))


def structured_size(v):
    """N108: byte length of the JCS form of a structured result (mirror of semantic.StructuredSize)."""
    return jcs_len(v)


STRUCTURED_MAX_DEPTH = 15           # N112: one level inside the RESULT payload, whose limit is 16 (Common 3)


def depth(v):
    """Nested containers as canon counts them: a scalar is 0, {} or [] is 1."""
    if isinstance(v, dict):
        return 1 + max((depth(e) for e in v.values()), default=0)
    if isinstance(v, list):
        return 1 + max((depth(e) for e in v), default=0)
    return 0


def check_structured(v):
    """Mirror of semantic.CheckStructured: None, "depth" (over 15) or "size" (JCS over 256 KiB)."""
    if depth(v) > STRUCTURED_MAX_DEPTH:
        return "depth"
    if structured_size(v) > STRUCTURED_CAP:
        return "size"
    return None


def _sem(typ, p):
    if typ == "POLICY":
        for i, a in enumerate(p["approvers"]):                                  # approver key ID (3, R205)
            if a["key_id"] != _kid("wa:", _b64d(a["credential_id"])):
                return "E_SCHEMA", "/approvers/%d/key_id" % i
        for i, k in enumerate(p["catalog_signers"]):
            bad = _key(k, "/catalog_signers/%d" % i, "ed25519")
            if bad:
                return "E_SCHEMA", bad
        for i, k in enumerate(p["roots"]["keys"]):
            bad = _key(k, "/roots/keys/%d" % i, "ed25519")
            if bad:
                return "E_SCHEMA", bad
        for i, k in enumerate(p["server_job_keys"]):
            bad = _key(k, "/server_job_keys/%d" % i)
            if bad:
                return "E_SCHEMA", bad
    elif typ == "DEVICE_RECORD":
        bad = _key(p["executor_key"], "/executor_key")
        if bad:
            return "E_SCHEMA", bad
    elif typ == "TASK":
        for name in sorted(p["params"], key=lambda k: k.encode("utf-16-be")):
            spec, base = p["params"][name], "/params/" + _esc(name)
            if "items" in spec and "pattern" in spec["items"] and not re2_valid(spec["items"]["pattern"]):
                return "E_SCHEMA", base + "/items/pattern"
            if "pattern" in spec and not re2_valid(spec["pattern"]):
                return "E_SCHEMA", base + "/pattern"
            bad = _default_matches(spec, base)                                   # N110, after its patterns
            if bad:
                return "E_SCHEMA", bad
        if p["kind"] == "script" and p["risk"] == "read-only" and p["run_as"] != "unprivileged":   # 7.1
            return "E_TASK_INVALID", "/run_as"
    elif typ == "STANDING_APPROVAL":                                             # N104: the extra pattern (5.10)
        for i, t in enumerate(p["tasks"]):
            pc = t.get("param_constraints", {})
            for name in sorted(pc, key=lambda k: k.encode("utf-16-be")):
                if "pattern" in pc[name] and not re2_valid(pc[name]["pattern"]):
                    return "E_SCHEMA", "/tasks/%d/param_constraints/%s/pattern" % (i, _esc(name))
    elif typ == "CONFIG_ITEM":
        b = p["body"]
        if p["kind"] == "log_filters":
            for i, r in enumerate(b.get("exclude", [])):
                if not re2_valid(r["message_regex"]):
                    return "E_SCHEMA", "/body/exclude/%d/message_regex" % i
            for i, r in enumerate(b.get("redact", [])):
                if not re2_valid(r["pattern"]):
                    return "E_SCHEMA", "/body/redact/%d/pattern" % i
        else:
            for i, repo in enumerate(b.get("internal_repos", [])):
                for j, c in enumerate(repo["cidrs"]):
                    if not cidr_private(c):
                        return "E_SCHEMA", "/body/internal_repos/%d/cidrs/%d" % (i, j)
    elif typ == "RESULT":
        lo_err, lo_out = raw_lower_bound(p["stderr"]), raw_lower_bound(p["stdout"])
        if lo_err + lo_out > OUTPUT_CAP:
            return "E_TOO_LARGE", "/stdout" if lo_out > lo_err else "/stderr"
        if "structured" in p and depth(p["structured"]) > STRUCTURED_MAX_DEPTH:     # N112
            return "E_NONCANONICAL", "/structured"
        if "structured" in p and structured_size(p["structured"]) > STRUCTURED_CAP:
            return "E_TOO_LARGE", "/structured"
    return "", ""


def payload_check(typ, payload, schema_validate):
    """Parse-level depth (Common 3: at most 16 containers, else E_NONCANONICAL), then the schema, then semantic_check.
    The payload is already parsed; schema_validate is schemas.validate (kept outside ref.py)."""
    if depth(payload) > 16:
        return {"code": "E_NONCANONICAL", "path": ""}
    s = schema_validate(typ, payload)
    if s["code"]:
        return s
    return semantic_check(typ, payload)


def semantic_check(typ, payload):
    code, path = _sem(typ, payload)
    return {"code": code, "path": path}


# ---- wua result selection (change list v2.26 N121): mirror of wua.SelectUpdates
WUA_MAX_UPDATES = 100
_SEV_RANK = {"Critical": 0, "Important": 1, "Moderate": 2, "Low": 3}


def select_updates(updates):
    """Severity (Critical..Low, then null), then kb (byte order, null last), then update_id; keep the first 100."""
    def key(u):
        kb = u.get("kb")
        return (_SEV_RANK.get(u.get("severity"), 4), kb is None, (kb or "").encode("utf-8"), u.get("update_id", "").encode("utf-8"))
    s = sorted(updates, key=key)
    return s[:WUA_MAX_UPDATES], len(s) > WUA_MAX_UPDATES


# ---- wua.NormalizeEndpoint (v2.26 N131) and wua.InstallOutcome (N130) mirrors
_HOST = re.compile(r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?|\[[0-9a-f:.]+\]")
_PATHCH = re.compile(r"[A-Za-z0-9._~!$&'()*+,;=:@%/-]*")


def normalize_endpoint(raw):
    """The WUServer value as signed in source_endpoint: trimmed of spaces and tabs, http/https, lower-case scheme and
    host, optional port 1-65535 as written, path kept without trailing '/', no userinfo, query or fragment, <= 512.
    Returns the string or None (not usable; the executor then signs source_endpoint null, v2.29 N133)."""
    s = raw.strip(" \t")
    i = s.find("://")
    if i < 0:
        return None
    scheme, rest = s[:i].lower(), s[i + 3:]
    if scheme not in ("http", "https") or "?" in rest or "#" in rest:
        return None
    j = rest.find("/")
    auth, path = (rest, "") if j < 0 else (rest[:j], rest[j:])
    if "@" in auth:
        return None
    if auth.startswith("["):
        k = auth.find("]")
        host, port = (auth[:k + 1], auth[k + 1:]) if k > 0 else (auth, "")
    else:
        host, _, p = auth.partition(":")
        port = ":" + p if _ else ""
    host = host.lower()
    if not _HOST.fullmatch(host):
        return None
    if port:
        digits = port[1:]
        if not re.fullmatch(r"[0-9]{1,5}", digits) or not 1 <= int(digits) <= 65535:
            return None
    path = path.rstrip("/")
    if not _PATHCH.fullmatch(path):
        return None
    out = scheme + "://" + host + port + path
    return out if len(out) <= 512 else None


def install_outcome(structured):
    """ok when no update failed and at least one was selected; nothing_to_do when nothing was selected and there is
    no result-level reason (N196); failed otherwise (a failed update, or a result-level reason)."""
    c = structured["counts"]
    if "reason" in structured or c["failed"] > 0:
        return "failed"
    if sum(c.values()) == 0:
        return "nothing_to_do"
    return "ok"



# ---------------------------------------------------------------- maintenance windows (Common 5.2; N297, slice 12)
from datetime import datetime as _dt
from zoneinfo import ZoneInfo as _Zone

_WDAYS = {"sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6}


def _hhmm(s):
    h, m = s.split(":")
    h, m = int(h), int(m)
    assert 0 <= h <= 24 and 0 <= m <= 59 and not (h == 24 and m != 0), s
    return h * 60 + m


def window_contains(w, t):
    """Days, start and end HH:MM in an IANA zone; an end at or before the start runs past midnight."""
    lt = _dt.fromtimestamp(t, _Zone(w["tz"]))
    minute = lt.hour * 60 + lt.minute
    wd = (lt.weekday() + 1) % 7          # Sunday = 0
    on = lambda d: any(_WDAYS[x.lower()] == d for x in w["days"])
    start, end = _hhmm(w["start"]), _hhmm(w["end"])
    if end > start:
        return on(wd) and start <= minute < end
    return (on(wd) and minute >= start) or (on((wd + 6) % 7) and minute < end)


def window_inside(classes, t):
    """Inside when every class has a window holding t; no class: never."""
    return bool(classes) and all(any(window_contains(w, t) for w in ws) for ws in classes)


def window_next(classes, frm, margin, horizon):
    """Earliest s >= frm in minute steps with s <= frm + horizon such that t stays inside from s for margin seconds
    (at least 60); (start, end of the occurrence as scanned) or None."""
    margin = max(margin, 60)
    run, t = -1, frm
    while t <= frm + horizon + margin:
        if not window_inside(classes, t):
            if run >= 0 and t - run >= margin:
                return run, t
            run = -1
        elif run < 0:
            if t > frm + horizon:
                break
            run = t
        t += 60
    if run >= 0 and frm + horizon + margin - run >= margin:
        return run, frm + horizon + margin
    return None


def window_fits(classes, now, not_before, not_after, margin):
    """N297: the approval check. An occurrence must start between max(now, not_before) and not_after."""
    frm = max(now, not_before)
    if not_after < frm:
        return None
    return window_next(classes, frm, margin, not_after - frm)


def window_plan(classes, not_before, validity, margin, max_validity, latest_not_before):
    """N297: creation planning. As asked when it fits; else not_after extended to the next occurrence (at most
    max_validity); else not_before moved to the occurrence's start. None: no occurrence by latest_not_before."""
    if window_next(classes, not_before, margin, validity) is not None:
        return not_before, not_before + validity
    r = window_next(classes, not_before, margin, max(latest_not_before - not_before, 0))
    if r is None:
        return None
    s, e = r
    if s - not_before <= max_validity:
        return not_before, not_before + min(max_validity, max(validity, e - not_before))
    return s, s + min(max_validity, max(validity, e - s))


# ---------------------------------------------------------------- after_job (Common 5.8, 8 step 7a; N232, slice 12)
EXECUTOR_FINAL = {"finished", "failed", "interrupted", "refused", "expired", "cancelled"}


def after_job(after, journal):
    """Start check of a job with after_job {job_id, job_digest} against the executor journal {job_id: {digest, state,
    outcome?}}: "ok", "wait" (not received or not ended; the executor answers E_WINDOW and keeps it queued) or
    "E_AFTER_JOB" (ended another way, a wua.install outcome nothing_to_do/failed, or another digest)."""
    e = journal.get(after["job_id"])
    if e is None:
        return "wait"
    if e["digest"] != after["job_digest"]:
        return "E_AFTER_JOB"
    if e["state"] not in EXECUTOR_FINAL:
        return "wait"
    if e["state"] != "finished" or e.get("outcome") in ("nothing_to_do", "failed"):
        return "E_AFTER_JOB"
    return "ok"
