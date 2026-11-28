# SPDX-License-Identifier: AGPL-3.0-only
# Repository: https://github.com/OldNGrumpy/ManageMyPrem
"""Generates ../testvectors/*.json from ref.py. Usage: python3 gen.py [outdir]"""
import json, os, sys
import ref

OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", "testvectors")
DAY = 86400
_J = lambda d: json.dumps(d, sort_keys=True, separators=(",", ":"))
def RPAYLOAD(p, set_id, reason="vector recovery set"):
    """N246: the signed payload of a recovery part built from its vector model: items as {kind, ref}, with reason."""
    return _J(dict(revocation_seq=p["seq"], checkpoint=True, checkpoint_set=set_id, part=p["part"], parts=p["parts"],
                   checkpoint_base=p["checkpoint_base"], recovery=True, reason=reason,
                   items=[dict(kind=k, ref=r) for k, r in (i.split(":", 1) for i in p["items"])]))
def RECOVER(p, set_id, head=None):
    """A recovery part with its payload and the head over it (or the given wrong head)."""
    p = dict(p, payload=RPAYLOAD(p, set_id))
    p["head_digest"] = head or ref.recovery_head_payload(p["payload"])["head"]
    return p
def MODEL_HEAD(p, set_id):
    """The pre-N246 model form (fixed members, items as "kind:ref" strings, no reason). Kept only to pin that it is
    refused everywhere now."""
    import hashlib
    pl = dict(checkpoint=True, checkpoint_base=p["checkpoint_base"], checkpoint_set=set_id, items=p["items"], part=p["part"],
              parts=p["parts"], recovery=True, revocation_seq=p["seq"])
    return "sha256:" + hashlib.sha256(b"MMP-RECOVERY-HEAD-v1\x00" + _J(pl).encode()).hexdigest()
def write(name, spec, cases):
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, name + ".json"), "w") as f:
        json.dump({"set": name, "spec": spec, "cases": cases}, f, indent=1, sort_keys=True)
    print(f"{name}: {len(cases)} cases")

# ---- risk
S = dict(kind="script", declared="change", run_as="system", network="none", reboot="never")
risk = [
 ("root script, no profile -> privileged", dict(S)),
 ("root script, restricted profile -> change", dict(S, sandbox_restricted=True, sandbox_enforceable=True)),
 ("root script, profile not enforceable (Windows) -> privileged", dict(S, sandbox_restricted=True, sandbox_enforceable=False)),
 ("R135: declared privileged + profile stays privileged", dict(S, declared="privileged", sandbox_restricted=True, sandbox_enforceable=True)),
 ("R135: declared privileged + exception stays privileged", dict(S, declared="privileged", exception=True)),
 ("exception lowers root script to change", dict(S, exception=True)),
 ("exception does not lower a policy floor", dict(S, exception=True, policy_floor="privileged")),
 ("exception lowers history", dict(S, exception=True, history="privileged")),
 ("profile does not lower history", dict(S, sandbox_restricted=True, sandbox_enforceable=True, history="privileged")),
 ("network makes privileged even with exception", dict(S, exception=True, network="repo-egress")),
 ("reboot makes privileged even with profile", dict(S, sandbox_restricted=True, sandbox_enforceable=True, reboot="allowed")),
 ("unprivileged read-only script stays read-only", dict(S, declared="read-only", run_as="unprivileged")),
 ("unprivileged script with network -> privileged", dict(S, declared="read-only", run_as="unprivileged", network="artifact")),
 ("read-only + system is invalid", dict(S, declared="read-only")),
 ("builtin reboot declared read-only -> change", dict(kind="builtin", action="system.reboot", declared="read-only")),
 ("builtin winget.upgrade -> privileged", dict(kind="builtin", action="winget.upgrade", declared="change")),
 ("builtin inventory with policy floor change", dict(kind="builtin", action="inventory.collect", declared="read-only", policy_floor="change")),
 ("V5: exception on an unprivileged script is ignored (history applies)", dict(S, declared="read-only", run_as="unprivileged", exception=True, history="change")),
 ("V5: exception on a builtin is ignored (history applies)", dict(kind="builtin", action="service.restart", declared="change", exception=True, history="privileged")),
 ("builtin pkg.upgrade with history privileged", dict(kind="builtin", action="pkg.upgrade", declared="change", history="privileged")),
]
write("risk", "LLD Common v0.9 7.1, 7.3 (R135, V5)", [{"name": n, "input": i, "expect": ref.effective_risk(i)} for n, i in risk])

# ---- URL prefix
P = "https://github.com/7zip/7zip/releases/download/"
url = [
 ("exact prefix child", "https://github.com/7zip/7zip/releases/download/26.06/7z.msi", P),
 ("other project same host", "https://github.com/evil/7zip/releases/download/26.06/7z.msi", P),
 ("host case-insensitive", "https://GitHub.COM/7zip/7zip/releases/download/x.msi", P),
 ("explicit default port", "https://github.com:443/7zip/7zip/releases/download/x.msi", P),
 ("other port", "https://github.com:8443/7zip/7zip/releases/download/x.msi", P),
 ("http scheme", "http://github.com/7zip/7zip/releases/download/x.msi", P),
 ("userinfo", "https://user@github.com/7zip/7zip/releases/download/x.msi", P),
 ("fragment", "https://github.com/7zip/7zip/releases/download/x.msi#a", P),
 ("dot-dot escapes prefix", "https://github.com/7zip/7zip/releases/download/../../../evil/x.msi", P),
 ("dot-dot stays inside", "https://github.com/7zip/7zip/releases/download/a/../x.msi", P),
 ("encoded slash", "https://github.com/7zip/7zip/releases/download/a%2F..%2F..%2Fx.msi", P),
 ("encoded backslash", "https://github.com/7zip/7zip/releases/download/a%5Cx.msi", P),
 ("encoded unreserved decoded", "https://github.com/7zip/7zip/releases/%64ownload/x.msi", P),
 ("encoded reserved kept, no match", "https://github.com/7zip/7zip/releases%3Fdownload/x.msi", P),
 ("query ignored", "https://github.com/7zip/7zip/releases/download/x.msi?token=1", P),
 ("encoded slash in the query is fine (signed redirect URLs)", "https://release-assets.githubusercontent.com/github-production-release-asset/1/2?X-Amz-Credential=AK%2F20261116%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Signature=ab", "https://release-assets.githubusercontent.com/"),
 ("backslash in the path", "https://github.com/7zip/7zip/releases/download/a\\..\\x.msi", P),
 ("segment boundary without trailing slash", "https://downloads.example.com/mmpevil/x.msi", "https://downloads.example.com/mmp"),
 ("segment boundary match", "https://downloads.example.com/mmp/x.msi", "https://downloads.example.com/mmp"),
 ("path is case-sensitive", "https://github.com/7Zip/7zip/releases/download/x.msi", P),
 ("non-ASCII host refused", "https://gíthub.com/7zip/7zip/releases/download/x.msi", P),
 ("punycode host is just ASCII", "https://xn--gthub-zsa.com/7zip/7zip/releases/download/x.msi", "https://xn--gthub-zsa.com/7zip/7zip/releases/download/"),
 ("ip literal vs host", "https://140.82.121.4/7zip/7zip/releases/download/x.msi", P),
 ("double slash kept, no match", "https://github.com//7zip/7zip/releases/download/x.msi", P),
]
write("urlprefix", "LLD Common v0.9 5.4.2 (R139); non-ASCII refused (proposal V3)", [{"name": n, "input": {"url": u, "prefix": p}, "expect": ref.match_prefix(u, p)} for n, u, p in url])

# ---- revocations
R = lambda seq, signers=("B",), items=None, **kw: dict(seq=seq, signers=list(signers), items=items or [f"task_digest:r{seq}"], **kw)
CP = lambda seq, signers=("B", "C"), **kw: R(seq, signers=signers, checkpoint=True, **kw)   # checkpoints need the threshold (C2)
st = lambda held=10, trusted=("B", "C"), union=(), threshold=2: dict(held_seq=held, trusted=list(trusted), union=list(union), catalog_threshold=threshold)
rev = [
 ("next in order", st(), [R(11)]),
 ("gap refused, then filled", st(), [R(12), R(11), R(12)]),
 ("replay of an old one", st(), [R(9)]),
 ("signer no longer trusted", st(), [R(11, signers=("A",))]),
 ("checkpoint jumps ahead (cumulative)", st(), [CP(20, items=[f"task_digest:r{i}" for i in range(1, 21)]), R(21)]),
 ("checkpoint below held is not needed", st(held=25), [CP(20)]),
 ("split checkpoint needs its base", st(held=5), [CP(30, checkpoint_base=20)]),
 ("split checkpoint chain", st(held=0), [CP(20), CP(30, checkpoint_base=20), R(31)]),
 ("C2: one signer may revoke a config digest", st(), [R(11, items=["config_digest:c1"])]),
 ("C2: one signer may not revoke a task ID", st(), [R(11, items=["task_id:patch.linux"])]),
 ("C2: one signer may not revoke an approver key", st(), [R(11, items=["approver_key:k1"])]),
 ("C2: one signer may not revoke a standing approval", st(), [R(11, items=["standing_id:s1"])]),
 ("C2: mixed items need the threshold", st(), [R(11, items=["task_digest:r11", "task_id:patch.linux"])]),
 ("C2: threshold of signers revokes a task ID and an approver key", st(), [R(11, signers=("B", "C"), items=["task_id:patch.linux", "approver_key:k1"])]),
 ("C2: the same signer twice is one signer", st(), [R(11, signers=("B", "B"), items=["task_id:patch.linux"])]),
 ("C2: a removed signer doesn't count towards the threshold", st(), [R(11, signers=("A", "B"), items=["task_id:patch.linux"])]),
 ("C2: checkpoint by one signer refused", st(), [CP(20, signers=("B",))]),
 ("C2: trust root may sign anything", st(), [R(11, signers=(), items=["approver_key:k1"], trust_root=True), CP(20, signers=(), trust_root=True)]),
 ("C2: threshold 1 installation (simple mode): one signer is the threshold", st(threshold=1), [R(11, items=["task_id:patch.linux"])]),
]
write("revocation", "LLD Common v0.9 5.7 (R128, R142, V2) + change list C2 (revocation thresholds)", [{"name": n, "input": {"state": s, "envelopes": e}, "expect": ref.apply_revocations(s, e)} for n, s, e in rev])

# ---- log batches
LB = lambda seq, d=None, **kw: dict(seq=seq, digest=d or f"d{seq}", **kw)
lst = lambda stored=(), retired=0: dict(stored={str(s): f"d{s}" for s in stored}, retired_seq=retired)
logs = [
 ("102 before 101: both stored", lst(range(1, 101)), [LB(102), LB(101)]),
 ("same batch twice: duplicate", lst(range(1, 102)), [LB(101)]),
 ("same seq other content: conflict", lst(range(1, 102)), [LB(101, "evil")]),
 ("replay after retention: expired", lst(range(501, 510), retired=500), [LB(300)]),
 ("bad signature", lst(), [LB(1, sig_ok=False)]),
 ("gap shown", lst([1, 2, 5]), [LB(7)]),
 ("V6: first batches never arrived are gaps too", lst([4, 5]), [LB(6)]),
 ("V6: nothing below the retention boundary counts", lst(range(501, 504), retired=500), [LB(505)]),
]
write("logbatch", "LLD Server v0.6 5.6 (R129, R147, V6)", [{"name": n, "input": {"state": s, "batches": b}, "expect": ref.ingest_logbatches(s, b)} for n, s, b in logs])

# ---- inventory
IV = lambda seq, kind="delta", base=None, d=None: dict(seq=seq, kind=kind, base_seq=base, digest=d or f"i{seq}")
ist = lambda cur=40, hist=(40,): dict(stored_seq=cur, history={str(h): f"i{h}" for h in hist})
inv = [
 ("offline chain 41-42-43", ist(), [IV(41, base=40), IV(42, base=41), IV(43, base=42)]),
 ("retry of an applied delta", ist(42, (40, 41, 42)), [IV(42, base=41)]),
 ("delta on the wrong base", ist(), [IV(42, base=41)]),
 ("newer full replaces", ist(), [IV(50, kind="full")]),
 ("older full not in history", ist(), [IV(30, kind="full")]),
 ("same seq other content", ist(), [IV(40, kind="full", d="other")]),
]
write("inventory", "LLD Common v0.9 5.13 (R139)", [{"name": n, "input": {"state": s, "items": i}, "expect": ref.ingest_inventory(s, i)} for n, s, i in inv])

# ---- catalog delivery (server chunks + client cursor), as a lifecycle with a reconnect
cat = {"generation": 7, "header_size": 1000, "items": [{"digest": f"sha256:{i:02x}", "size": 300_000} for i in range(10)]}
budget = 1_000_000
steps, have, req = [], set(), {"held": 6}
for n in range(6):
    out = ref.server_catalog_chunk(cat, req, budget)["objects"]
    got = [o for o in out if o != "HEADER"]
    if n == 1: got = got[:1]   # connection dropped after the first object of the second response
    have |= set(got)
    after = ref.client_catalog_after([i["digest"] for i in cat["items"]], have)
    done = len(have) == len(cat["items"])
    steps.append({"request": dict(req), "response": out, "received": got, "client_after": after, "activated": done})
    if done: break
    req = {"held": 6, "pending": 7, "after": after}
write("catalog_delivery", "LLD Common v0.9 10.1 (R141) with header-first order (proposal V1)", [{"name": "10 x 300 KB items, 1 MB budget, drop mid second response", "input": {"catalog": cat, "budget": budget}, "expect": {"steps": steps}}])

# ---- fleet reference
NOW = 1_800_000_000
H = lambda rev_days_ago, seen_days_ago, signed=False, devices=10: dict(revision=NOW - rev_days_ago * DAY, first_seen=NOW - seen_days_ago * DAY, signed=signed, devices=devices)
daily = [H(d, d) for d in range(0, 10)]
fleet = [
 ("daily fleet, frozen device 5 days behind", daily, NOW - 5 * DAY, {}),
 ("daily fleet, device on yesterday's revision", daily, NOW - 1 * DAY, {}),
 ("signed reports present: unsigned ignored", [H(1, 3, signed=True), H(0, 3, signed=False)], NOW - 1 * DAY - 10, {}),
 ("unsigned value in the future ignored", [H(5, 5), H(-10, 3, devices=5)], NOW - 5 * DAY, {}),
 ("forged newer revision from one device ignored", [H(5, 5), H(0, 3, devices=1)], NOW - 5 * DAY, {"key_devices": 10}),
 ("single-device key: no fleet reference", [H(5, 5, devices=1)], NOW - 5 * DAY, {"key_devices": 1}),
]
fc = []
for n, hist, dev, kw in fleet:
    r = ref.fleet_reference(hist, NOW, 2 * DAY, **kw)
    fc.append({"name": n, "input": {"history": hist, "now": NOW, "grace": 2 * DAY, "device_revision": dev, **kw}, "expect": {"reference": r, "stale": ref.stale(dev, r)}})
write("fleet_reference", "LLD Server v0.6 9.7 (R144; min 2 devices = proposal V4)", fc)

# ---- lifecycle: enrollment after signer removal
life = R(1, signers=("A",)), R(2, signers=("A",))
envs = [CP(20, items=[f"task_digest:r{i}" for i in range(1, 21)]), R(21), R(22)]
write("lifecycle_enrollment", "LLD Common v0.9 5.7 (R142), test T83", [
 {"name": "new device, signer A removed: old envelopes refused, checkpoint + later accepted",
  "input": {"state": st(held=0), "envelopes": list(life) + envs}, "expect": ref.apply_revocations(st(held=0), list(life) + envs)}])

# ---- checkpoint delivery (N7, N8): server picks the envelopes from the device's held seq, the device installs them;
# rounds repeat (reconnects) until nothing is sent or a round makes no progress
TD = lambda a, b: [f"task_digest:r{i}" for i in range(a + 1, b + 1)]
def CSET(sid, seqs, signers=("B", "C"), part_signers=None, trust_root=False):
    """A complete set: part k covers (seq of part k-1, seq of part k]; part_signers {k: signers} overrides one part."""
    parts, base = [], 0
    for k, s in enumerate(seqs, 1):
        sg = (part_signers or {}).get(k, signers)
        parts.append(dict(part=k, parts=len(seqs), checkpoint_base=base, seq=s, items=TD(base, s), signers=list(sg), trust_root=trust_root))
        base = s
    return {"id": sid, "parts": parts}
def ORD(a, b, signers=("B",)):
    return [dict(seq=i, items=TD(i - 1, i), signers=list(signers)) for i in range(a, b + 1)]
dev = lambda held=0, trusted=("B", "C"), threshold=2, union=None: dict(held_seq=held, trusted=list(trusted), catalog_threshold=threshold,
                                                                     union=list(union) if union is not None else TD(0, held))
srv = lambda sets, revs: {"checkpoint_sets": sets, "revocations": revs}
S3 = srv([CSET("cs-3", [4, 8, 12])], ORD(1, 12, ("A",)) + ORD(13, 14))       # old ones signed by removed A
ROT = srv([CSET("cs-old", [4, 8], signers=("A",)), CSET("cs-new", [5, 10], signers=("B",))], ORD(1, 10, ("A",)) + ORD(11, 12))
RES = srv([CSET("cs-a", [10], signers=("A", "B")), CSET("cs-b", [10])], ORD(1, 10, ("A",)) + ORD(11, 11))
cpd = [
 ("review example: fresh device, 2-part set (100 base 0, 200 base 100)", dev(), srv([CSET("cs-1", [100, 200])], ORD(1, 200, ("A",)) + ORD(201, 203)), 0),
 ("fresh device, 3-part set", dev(), S3, 0),
 ("device inside the set starts at the right part (held 6 -> part 2)", dev(6), S3, 0),
 ("device at a part boundary starts at the next part (held 8 -> part 3)", dev(8), S3, 0),
 ("device at the set's end gets only ordinary revocations", dev(12), S3, 0),
 ("device past the set's end", dev(13), S3, 0),
 ("device up to date gets nothing", dev(14), S3, 0),
 ("reconnect after each part (max 1)", dev(), S3, 1),
 ("two per response (max 2)", dev(), S3, 2),
 ("signer rotation: older set by removed A ignored, newer set by B verifies, fresh device", dev(trusted=("B",), threshold=1), ROT, 1),
 ("signer rotation: device that applied the old set's part 1 (held 4) continues with the new set", dev(4, trusted=("B",), threshold=1), ROT, 0),
 ("N8: re-signed set at the same seq: the newest set is sent", dev(), RES, 0),
 ("N8: device already at the re-signed set's seq gets nothing from it", dev(10), RES, 0),
 ("part signed by a removed signer refused, device stalls at part 1", dev(), srv([CSET("cs-x", [4, 8], part_signers={2: ("A", "B")})], ORD(1, 8, ("A",)) + ORD(9, 9)), 0),
 ("threshold 2, part with one signer refused, nothing advances", dev(), srv([CSET("cs-y", [4, 8], part_signers={1: ("B",)})], ORD(1, 8, ("A",)) + ORD(9, 9)), 0),
 ("trust root signs the set when too few signers remain", dev(trusted=("B",), threshold=2), srv([CSET("cs-r", [4, 8], signers=(), trust_root=True)], ORD(1, 8, ("A",)) + ORD(9, 10, ("B",))), 0),
 ("no checkpoint set: ordinary revocations only", dev(2), srv([], ORD(1, 5)), 0),
]
write("checkpoint_delivery", "change list v2.10 N7 (checkpoint sets, delivery from the first part whose base the device holds) and N8 (identity: checkpoint_set + part); Common 5.7, 10.1; Server 5.5",
      [{"name": n, "input": {"device": d, "server": s, "max": m}, "expect": ref.simulate_delivery(d, s, m)} for n, d, s, m in cpd])

# ---- checkpoint coverage (change list v2.11 N19, review 5 #2): every prefix of a set must cover what was revoked up to it
def CS(sid, parts):
    """parts: [(seq, items)]; chain fields filled in correctly so only coverage is under test."""
    out, base = [], 0
    for k, (s, it) in enumerate(parts, 1):
        out.append(dict(part=k, parts=len(parts), checkpoint_base=base, seq=s, items=list(it)))
        base = s
    return dict(id=sid, parts=out)
O = lambda *revs: [dict(seq=s, items=list(it)) for s, it in revs]
r = lambda *n: [f"task_digest:r{i}" for i in n]
o12 = ORD(1, 12)
cov = [
 ("one part covering everything", CS("c1", [(12, r(*range(1, 13)))]), o12),
 ("three parts, each with the items of its own range", CS("c3", [(4, r(1, 2, 3, 4)), (8, r(5, 6, 7, 8)), (12, r(9, 10, 11, 12))]), o12),
 ("review 5 example: A (seq 1) moved to part 2, B (seq 2) in part 1; final union intact",
  CS("rv5", [(1, ["task_digest:B"]), (2, ["task_digest:A"])]), O((1, ["task_digest:A"]), (2, ["task_digest:B"]))),
 ("early item moved to a later part, final union intact", CS("mv", [(4, r(1, 2, 4)), (8, r(3, 5, 6, 7, 8)), (12, r(9, 10, 11, 12))]), o12),
 ("item placed in a part before its revocation's seq", CS("ea", [(4, r(1, 2, 3, 4, 6)), (8, r(5, 7, 8)), (12, r(9, 10, 11, 12))]), o12),
 ("item that was never revoked", CS("nv", [(4, r(1, 2, 3, 4)), (8, r(5, 6, 7, 8, 99)), (12, r(9, 10, 11, 12))]), o12),
 ("item dropped from the last part", CS("dr", [(4, r(1, 2, 3, 4)), (8, r(5, 6, 7, 8)), (12, r(9, 10, 12))]), o12),
 ("item repeated in a later part is allowed", CS("dup", [(4, r(1, 2, 3, 4)), (8, r(4, 5, 6, 7, 8))]), ORD(1, 8)),
 ("item revoked twice counts from its first revocation", CS("tw", [(4, r(1, 2)), (8, r(5))]),
  O((1, r(1)), (2, r(2)), (3, []), (4, []), (5, r(5, 2)), (6, []), (7, []), (8, []))),
 ("empty ordinary revocations need nothing", CS("em", [(3, r(1)), (6, [])]), O((1, r(1)), (2, []), (3, []), (4, []), (5, []), (6, []))),
 ("revocations above the set's last seq aren't required", CS("ab", [(8, r(*range(1, 9)))]), o12),
 ("broken chain is refused before coverage", dict(id="ch", parts=[dict(part=1, parts=2, checkpoint_base=0, seq=4, items=r(1, 2, 3, 4)),
  dict(part=2, parts=2, checkpoint_base=3, seq=8, items=r(5, 6, 7, 8))]), ORD(1, 8)),
]
write("checkpoint_coverage", "change list v2.11 N19 (review 5 #2): every prefix of a checkpoint set covers every item revoked up to that part's seq and nothing later; Common 5.7, Server 6.1 step 5",
      [{"name": n, "input": {"set": cs, "ordinary": o}, "expect": ref.coverage_result(cs, o)} for n, cs, o in cov])

# ---- checkpoint source verification in mmp-sign (change list v2.12 N24, review 6 #1)
def POL(v, signers, thr=2, ok=True): return dict(version=v, catalog_signers=list(signers), threshold=thr, trust_root_signed=ok)
PCH = [POL(1, "ABC"), POL(2, "BC"), POL(3, "CD")]          # A removed in 2, B removed in 3
DG = lambda i: f"sha256:rev{i:04d}"          # stand-in object digests of ordinary revocations (N28 chain)
def SRC(a, b, signers=("B",), pv=2): return [dict(seq=i, items=TD(i - 1, i), signers=list(signers), trust_root=False, policy_version=pv,
                                                  digest=DG(i), prev_digest=DG(i - 1) if i > 1 else None) for i in range(a, b + 1)]
def BSET(sid, seqs, signers=("B", "C"), pv=2):
    cs = CS(sid, [(q, TD(b, q)) for b, q in zip([0] + seqs[:-1], seqs)])
    for p in cs["parts"]: p.update(signers=list(signers), trust_root=False, head_digest=DG(p["seq"]), digest=f"sha256:{sid}-part{p['part']}")
    return dict(policy_version=pv, set=cs)
def DRAFT(sid, seqs, drop=()):
    cs = CS(sid, [(q, [i for i in TD(b, q) if i not in drop]) for b, q in zip([0] + seqs[:-1], seqs)])
    for p in cs["parts"]: p["head_digest"] = DG(p["seq"])
    return cs
B1 = BSET("cp-1", [10, 20])
ANCHOR = lambda bs: dict(set_id=bs["set"]["id"], parts=[p["digest"] for p in bs["set"]["parts"]],
                         last_seq=bs["set"]["parts"][-1]["seq"], head_digest=bs["set"]["parts"][-1]["head_digest"])
PCH[1]["checkpoint_anchor"] = ANCHOR(B1)      # N31: policy 2 (A removed) records cp-1, signed in the same round
def V(policies=PCH, baseline=B1, source=None, draft=None, journal=None, **extra):
    v = dict(policies=policies, baseline=baseline, source=SRC(21, 30) if source is None else source,
             draft=DRAFT("cp-2", [20, 30]) if draft is None else draft)
    if journal is not None: v["journal"] = journal
    v.update(extra)
    return v
src_a_pv2 = SRC(21, 30); src_a_pv2[3] = dict(src_a_pv2[3], signers=["A"])
src_gap = [r for r in SRC(21, 30) if r["seq"] != 25]
src_dec = SRC(21, 24) + SRC(25, 25, pv=1) + SRC(26, 30)
src_tid = SRC(21, 30); src_tid[1] = dict(src_tid[1], items=["task_id:t-22"])
src_fork = SRC(21, 30); src_fork[4] = dict(src_fork[4], digest="sha256:forged25")          # 25 swapped; 26 still links to the real 25
src_base = SRC(21, 30); src_base[0] = dict(src_base[0], prev_digest="sha256:other20")
src_c28 = SRC(21, 30); src_c28[7] = dict(src_c28[7], signers=["C"])                         # C (remaining) signed 28
JN = lambda *e: ref.journal_entries(e)
def _rb():
    items = TD(0, 30) + ["task_digest:X"]
    p = dict(part=1, parts=1, checkpoint_base=0, seq=31, items=items, signers=[], trust_root=True, recovery=True,
             digest="sha256:cp-r31-part1")
    return dict(policy_version=3, set=dict(id="cp-r31", parts=[RECOVER(p, "cp-r31")]))
RB = _rb()
B30 = BSET("cp-30", [20, 30], signers=("C", "D"), pv=3)
DH30 = DRAFT("cp-2", [20, 30]); DH30["parts"][1]["head_digest"] = "sha256:other30"   # consistent with the presented (wrong) history
PCH30 = [dict(p) for p in PCH]; PCH30[2] = dict(PCH30[2], checkpoint_anchor=ANCHOR(B30))   # policy 3 (B removed) anchors cp-30
RHEAD = RB["set"]["parts"][0]["head_digest"]
RSRC = [dict(seq=32, items=["task_digest:r32"], signers=["C"], trust_root=False, policy_version=3, digest=DG(32), prev_digest=RHEAD)]
def ND(drop, seqs=(31, 32)):
    allitems = TD(0, 30) + ["task_digest:X"]
    parts, base = [], 0
    for k, q in enumerate(seqs, 1):
        its = allitems if k == 1 else ["task_digest:r32"]
        parts.append(dict(part=k, parts=len(seqs), checkpoint_base=base, seq=q, items=[i for i in its if i not in drop],
                          head_digest=RHEAD if q == 31 else DG(q)))
        base = q
    return dict(id="cp-n", parts=parts)
def RDRAFT(sid, seqs, drop=(), head=None):
    d = dict(DRAFT(sid, seqs, drop=drop), recovery=True)
    d["parts"] = [RECOVER(p, sid, head(p) if callable(head) else head) for p in d["parts"]]
    return d
jn_ok = JN(("checkpoint", "cp-1/2", "sha256:cp-1-part2"), ("revocation", "22", DG(22)), ("revocation", "27", DG(27)))
jn_bad = [dict(e) for e in jn_ok]; jn_bad[1]["digest"] = DG(99)                             # edited after the fact
dr_head = DRAFT("cp-2", [20, 30]); dr_head["parts"][1]["head_digest"] = "sha256:forged30"
nv = [
 ("review 6 scenario: second checkpoint after B's removal; A-signed history covered by the baseline, B-signed revocations checked against policy 2", V()),
 ("first checkpoint after A's removal: no baseline, revocations 1-20 by A checked against policy 1", V(baseline=None, source=SRC(1, 20, ("A",), 1), draft=DRAFT("cp-1", [10, 20]))),
 ("re-signed set with nothing new: source empty, draft ends at the baseline's seq", V(source=[], draft=DRAFT("cp-2", [20]))),
 ("source revocation signed by A, recorded under policy 2 (A not trusted there)", V(source=src_a_pv2)),
 ("gap: revocation 25 missing from the source", V(source=src_gap)),
 ("source doesn't start right after the baseline (21 missing)", V(source=SRC(22, 30))),
 ("recorded policy version goes backwards (25 under policy 1 after 24 under policy 2)", V(source=src_dec)),
 ("recorded policy version below the baseline's", V(source=SRC(21, 30, ("A",), 1))),
 ("recorded policy version not in the chain", V(source=SRC(21, 30, pv=9))),
 ("policy chain broken: version 2 not signed by the trust root", V(policies=[POL(1, "ABC"), POL(2, "BC", ok=False), POL(3, "CD")])),
 ("baseline part with one signer, its policy needs two", V(baseline=BSET("cp-1", [10, 20], signers=("B",)))),
 ("draft drops an item of the baseline", V(draft=DRAFT("cp-2", [20, 30], drop=("task_digest:r7",)))),
 ("draft drops an item of a source revocation", V(draft=DRAFT("cp-2", [20, 30], drop=("task_digest:r27",)))),
 ("draft ends above the last source revocation", V(draft=DRAFT("cp-2", [20, 31]))),
 ("draft splits inside a baseline part (the baseline only proves r11-r20 by seq 20, not by 15)", V(draft=DRAFT("cp-2", [15, 30]))),
 ("task_id item signed by one signer (needs the policy's threshold)", V(source=src_tid)),
 ("N28: chain broken inside the source (25 swapped, 26 links to the real 25)", V(source=src_fork)),
 ("N28: first source revocation doesn't link to the baseline's head", V(source=src_base)),
 ("N28: draft part's head_digest isn't the revocation at its seq", V(draft=dr_head)),
 ("N28: journal entries match the history", V(journal=jn_ok)),
 ("N28: journal shows a different digest for 24 than the presented history (substitution)", V(journal=JN(("revocation", "24", "sha256:real24")))),
 ("N28: journal holds a revocation above the draft's end (history cut short)", V(journal=JN(("revocation", "32", DG(32))))),
 ("N28: journal holds a different digest for a baseline part", V(journal=JN(("checkpoint", "cp-1/1", "sha256:other")))),
 ("N28: journal edited after the fact (hash chain broken)", V(journal=jn_bad)),
 ("N28: tail after C's revocation 28 is only 29-30", V(source=src_c28)),
 ("N29: recovered revocations by A (no record) before a recorded one under policy 1: accepted", V(baseline=None,
   source=SRC(1, 9, ("A",), 1) + [dict(r, policy_version=None) for r in SRC(10, 15, ("A",), 1)] + SRC(16, 20, ("A",), 1), draft=DRAFT("cp-1", [10, 20]))),
 ("N29: recovered revocation by A between records under policy 2 (A not trusted): refused", V(source=SRC(21, 24) + [dict(SRC(25, 25, ("A",))[0], policy_version=None)] + SRC(26, 30))),
 ("N29: recovered revocation by C between records under policy 2: accepted", V(source=SRC(21, 24) + [dict(SRC(25, 25, ("C",))[0], policy_version=None)] + SRC(26, 30))),
 ("N29: recovered tail by B with no later record: accepted under policy 2, all in the reviewed tail", V(source=SRC(21, 24) + [dict(r, policy_version=None) for r in SRC(25, 30)])),
 ("N29: recovered tail signed only by D (trusted from policy 3 on): accepted, tail", V(source=SRC(21, 27) + [dict(r, policy_version=None) for r in SRC(28, 30, ("D",))])),
 ("N29: recovered revocation before a record that goes backwards: refused", V(source=SRC(21, 24) + [dict(SRC(25, 25)[0], policy_version=None)] + SRC(26, 30, pv=1))),
 ("N31: forged baseline by retired A+B under policy 1, empty source, empty journal (new signer)",
  V(baseline=BSET("cp-x", [20], signers=("A", "B"), pv=1), source=[], draft=DRAFT("cp-y", [20], drop=("task_digest:r5",)), journal=[])),
 ("N31: baseline with the anchored set's ID but other part digests", V(baseline=dict(B1, set=dict(B1["set"], parts=[dict(p, digest="sha256:x") for p in B1["set"]["parts"]])))),
 ("N31: baseline signed by current signers C+D, no anchor: accepted", V(baseline=BSET("cp-c", [10, 20], signers=("C", "D"), pv=3), source=SRC(21, 30, ("C",), 3))),
 ("N31: unanchored baseline found in this signer's journal: accepted", V(policies=[dict(p) for p in PCH[:1]] + [dict(PCH[1], checkpoint_anchor=None), PCH[2]],
  journal=JN(("checkpoint", "cp-1/1", "sha256:cp-1-part1"), ("checkpoint", "cp-1/2", "sha256:cp-1-part2")))),
 ("N31: same without the journal: refused", V(policies=[dict(p) for p in PCH[:1]] + [dict(PCH[1], checkpoint_anchor=None), PCH[2]])),
 ("N32: recovery set over a gap (25 lost everywhere), item r25 declared",
  V(source=SRC(21, 24) + SRC(26, 30), draft=RDRAFT("cp-r", [31], drop=("task_digest:r31",)), max_reported_seq=30)),
 ("N32: recovery set missing a known item", V(source=SRC(21, 24) + SRC(26, 30), draft=RDRAFT("cp-r", [31], drop=("task_digest:r3", "task_digest:r31")), max_reported_seq=30)),
 ("N32: recovery set not above the highest seq a device reported", V(source=SRC(21, 24) + SRC(26, 30), draft=RDRAFT("cp-r", [31], drop=("task_digest:r31",)), max_reported_seq=35)),
 ("N32: recovery set in two parts", V(source=SRC(21, 24) + SRC(26, 30), draft=RDRAFT("cp-r", [31, 32]), max_reported_seq=30)),
 ("N32: the same gap without a recovery draft is refused", V(source=SRC(21, 24) + SRC(26, 30), draft=DRAFT("cp-2", [20, 30]))),
 ("N32: recovery set on a forged baseline is still refused", V(baseline=BSET("cp-x", [20], signers=("A", "B"), pv=1), source=[], draft=RDRAFT("cp-r", [21], drop=("task_digest:r21",)), max_reported_seq=20)),
 ("N34: recovery set whose head_digest isn't the digest of its payload", V(source=SRC(21, 24) + SRC(26, 30),
  draft=RDRAFT("cp-r", [31], drop=("task_digest:r31",), head="sha256:" + "0" * 64), max_reported_seq=30)),
 ("N35: recovered baseline (no import record) matching its policy anchor: accepted", V(baseline=dict(B1, policy_version=None))),
 ("N35: recovered baseline signed by current signers C+D: accepted", V(baseline=BSET("cp-c", [10, 20], signers=("C", "D"), pv=None), source=SRC(21, 30, ("C",), 3))),
 ("N35: recovered baseline by retired A+B, no anchor: refused", V(baseline=BSET("cp-x", [20], signers=("A", "B"), pv=None), source=[], draft=DRAFT("cp-y", [20]))),
 ("N35: recovered unanchored baseline in this signer's journal: still refused (journal route needs the recorded policy)",
  V(policies=[dict(p) for p in PCH[:1]] + [dict(PCH[1], checkpoint_anchor=None), PCH[2]], baseline=dict(B1, policy_version=None),
    journal=JN(("checkpoint", "cp-1/1", "sha256:cp-1-part1"), ("checkpoint", "cp-1/2", "sha256:cp-1-part2")))),
 ("N246: recovery set whose head is the old model form (no reason, items as strings): refused", V(source=SRC(21, 24) + SRC(26, 30),
  draft=RDRAFT("cp-r", [31], drop=("task_digest:r31",), head=lambda p: MODEL_HEAD(p, "cp-r")), max_reported_seq=30)),
 ("N246: recovery set whose head covers another reason than the one signed: refused", V(source=SRC(21, 24) + SRC(26, 30),
  draft=RDRAFT("cp-r", [31], drop=("task_digest:r31",), head=lambda p: ref.recovery_head_payload(RPAYLOAD(p, "cp-r", reason="another reason"))["head"]), max_reported_seq=30)),
 ("N36: recovery set 31 (X declared) as baseline, ordinary 32, normal set [31, 32] keeps X", V(baseline=RB, source=RSRC, draft=ND(()))),
 ("N36: same, the normal set drops X", V(baseline=RB, source=RSRC, draft=ND(("task_digest:X",)))),
 ("N36: normal set at the recovery seq itself (no ordinary revocation after it)", V(baseline=RB, source=[], draft=ND((), seqs=[31]))),
 ("N37: recovery baseline signed by catalog signers only", V(baseline=dict(RB, set=dict(RB["set"], parts=[dict(RB["set"]["parts"][0], trust_root=False, signers=["C", "D"])])), source=RSRC, draft=ND(()))),
 ("N246: recovery baseline whose head is the old model form: refused", V(baseline=dict(RB, set=dict(RB["set"], parts=[dict(RB["set"]["parts"][0], head_digest=MODEL_HEAD(RB["set"]["parts"][0], "cp-r31"))])), source=RSRC, draft=ND(()))),
 ("N38: recovery baseline whose head isn't the domain-separated payload hash", V(baseline=dict(RB, set=dict(RB["set"], parts=[dict(RB["set"]["parts"][0], head_digest="sha256:" + "1" * 64)])), source=RSRC, draft=ND(()))),
 ("N40: anchors at 20 and 30, baseline 20, empty source, draft ending at 20 (truncated): refused", V(policies=PCH30, source=[], draft=DRAFT("cp-2", [20]))),
 ("N40: baseline 20 with source 21-30 whose 30 is the one anchor 30 committed to: accepted", V(policies=PCH30)),
 ("N40: same with a different revocation 30: refused", V(policies=PCH30, source=SRC(21, 29) + [dict(SRC(30, 30)[0], digest="sha256:other30")], draft=DH30)),
 ("N40: baseline is the latest anchored set itself: accepted", V(policies=PCH30, baseline=B30, source=[], draft=DRAFT("cp-3", [20, 30]))),
 ("N45: anchor 30, newer baseline 130 signed by current signers, source 131: accepted (no digest at 30 needed)",
  V(policies=PCH30, baseline=BSET("cp-130", [130], signers=("C", "D"), pv=3), source=SRC(131, 131, ("C",), 3), draft=DRAFT("cp-131", [130, 131]))),
 ("N45: same baseline with a part boundary at 30 whose head isn't the anchored one: refused",
  V(policies=PCH30, baseline=dict(BSET("cp-130b", [30, 130], signers=("C", "D"), pv=3), set=dict(BSET("cp-130b", [30, 130], signers=("C", "D"), pv=3)["set"],
    parts=[dict(p, head_digest="sha256:other30") if p["seq"] == 30 else p for p in BSET("cp-130b", [30, 130], signers=("C", "D"), pv=3)["set"]["parts"]])),
    source=SRC(131, 131, ("C",), 3), draft=dict(DRAFT("cp-131", [30, 130, 131]), parts=[dict(p, head_digest="sha256:other30") if p["seq"] == 30 else p for p in DRAFT("cp-131", [30, 130, 131])["parts"]]))),
 ("N42: two-part baseline re-signed as two parts (each part counts at its own seq)", V(source=[], draft=DRAFT("cp-2", [10, 20]))),
 ("N33: C's revocation 28 is in the history but not in C's journal (last entry cut off)",
  V(source=src_c28, journal=JN(("checkpoint", "cp-1/1", "sha256:cp-1-part1"), ("checkpoint", "cp-1/2", "sha256:cp-1-part2"), ("revocation", "22", DG(22))), me="C")),
 ("N33: same with the journal started at 29: accepted", V(source=src_c28, journal=JN(("revocation", "22", DG(22))), me="C", journal_start=29)),
 ("N33: journal shorter than the key store copy (last entries deleted)", V(journal=jn_ok[:2], keystore=dict(count=3, head=jn_ok[2]["hash"]))),
 ("N33: same after the signer confirmed a restore", V(journal=jn_ok[:2], keystore=dict(count=3, head=jn_ok[2]["hash"]), restore_confirmed=True)),
 ("N33: journal matches the key store copy", V(journal=jn_ok, keystore=dict(count=3, head=jn_ok[2]["hash"]))),
 ("N33: journal ends elsewhere than the key store copy", V(journal=JN(("revocation", "22", DG(22)), ("revocation", "23", DG(23)), ("revocation", "24", DG(24))), keystore=dict(count=3, head=jn_ok[2]["hash"]))),
 ("trust root signs a source revocation the remaining signers couldn't", V(source=SRC(21, 23) + [dict(seq=24, items=TD(23, 24), signers=[], trust_root=True, policy_version=2, digest=DG(24), prev_digest=DG(23))] + SRC(25, 30))),
]
write("checkpoint_source", "change list v2.12 N24 (review 6 #1), N28 (revocation chain, mmp-sign journal, tail), v2.13 N29 (recovered revocations), N31 (anchored baseline), N32 (recovery set) and N33 (journal truncation): mmp-sign verifies a checkpoint draft's source against the POLICY chain, a baseline set and the ordinary revocations above it, each under the policy version recorded at its import; contiguous seqs; prefix rule against baseline + source; Common 5.7, Server 6.1 step 5",
      [{"name": n, "input": i, "expect": ref.verify_checkpoint_source(i)} for n, i in nv])

# ---- executor revocation chain (change list v2.12 N28): prev_digest must equal the held head digest
def RV(i, prev=None, digest=None, signers=("B",)):
    return dict(seq=i, items=TD(i - 1, i), signers=list(signers), digest=digest or DG(i), prev_digest=DG(i - 1) if prev is None and i > 1 else prev)
CPP = lambda seq, base, head: dict(seq=seq, items=TD(base, seq), signers=["B", "C"], checkpoint=True, checkpoint_base=base, head_digest=head)
ST = lambda held=0, head=None: dict(held_seq=held, trusted=["B", "C"], catalog_threshold=2, union=TD(0, held), head_digest=head)
chain = [
 ("chain from seq 1", ST(), [RV(1), RV(2), RV(3)]),
 ("next revocation links to the held head", ST(3, DG(3)), [RV(4), RV(5)]),
 ("fork: revocation 4 links to another 3", ST(3, DG(3)), [RV(4, prev="sha256:other3"), RV(4)]),
 ("fork stops the device; the honest 5 after a forged 4 is a gap", ST(3, DG(3)), [RV(4, prev="sha256:other3"), RV(5)]),
 ("checkpoint part sets the head; the next revocation links to it", ST(0), [CPP(10, 0, DG(10)), RV(11)]),
 ("checkpoint part with a head that isn't the real 10: revocation 11 is a fork", ST(0), [CPP(10, 0, "sha256:other10"), RV(11)]),
 ("first revocation must have no prev_digest", ST(), [RV(1, prev="sha256:x")]),
 ("N32: recovery set (one part, base 0, seq above all) on a device holding 25; the chain restarts at its digest", ST(25, DG(25)),
  [RCP := RECOVER(dict(CPP(31, 0, None), recovery=True, checkpoint_set="cp-r", part=1, parts=1, signers=[], trust_root=True), "cp-r"),
   RV(32, prev=RCP["head_digest"])]),
 ("N246: recovery part whose head is the old model form (no reason, items as strings): refused", ST(25, DG(25)),
  [dict(RCP, head_digest=MODEL_HEAD(RCP, "cp-r")), RV(26)]),
 ("N34: recovery part whose head_digest isn't its payload digest is refused", ST(25, DG(25)),
  [dict(RCP, head_digest="sha256:" + "0" * 64), RV(26)]),
 ("N37: recovery part signed by the catalog threshold only: refused, state unchanged", ST(25, DG(25)),
  [dict(RCP, trust_root=False, signers=["B", "C"]), RV(26)]),
 ("N37: recovery part in two parts: refused, state unchanged", ST(25, DG(25)),
  [RECOVER(dict(RCP, parts=2), "cp-r"), RV(26)]),   # head right for its payload; only the shape is wrong
]
write("revocation_chain", "change list v2.12 N28: executor keeps the head digest; an ordinary revocation must link to it (E_REVOCATION_FORK); a checkpoint part sets it; Common 5.7, 12",
      [{"name": n, "input": {"state": st, "envelopes": envs}, "expect": ref.apply_revocations(st, envs)} for n, st, envs in chain])

# ---- recovery head over the real signed payload (change list v2.15 N39)
import json as _json
RP = dict(revocation_seq=31, checkpoint=True, checkpoint_set="0193f0a2-7c1e-7d40-9a51-3c2b8e6f0a11", part=1, parts=1,
          checkpoint_base=0, recovery=True, reason="server recovery 2026-11-18: revocation 25 lost, X declared from incident record",
          items=[dict(kind="task_digest", ref="sha256:" + "a" * 64), dict(kind="task_id", ref="t-backup-legacy")])
J = lambda d: _json.dumps(d, sort_keys=True, separators=(",", ":"))
rh = [
 ("published example: real payload, items as {kind, ref} objects, with reason", J(RP)),
 ("same payload, members in another order and with whitespace: same head", _json.dumps(dict(reversed(list(RP.items()))), indent=2)),
 ("same payload with a head_digest member present: removed before hashing, same head", J(dict(RP, head_digest="sha256:" + "0" * 64))),
 ("reason changed: different head (every member but head_digest is covered)", J(dict(RP, reason="other"))),
 ("item order changed: different head (arrays keep their order)", J(dict(RP, items=list(reversed(RP["items"]))))),
 ("duplicate member: refused like any signed payload", J(RP)[:-1] + ',"part":1}'),
 ("float in the payload: refused", J(RP)[:-1] + ',"x":1.5}'),
 ("payload that isn't an object", "[1,2]"),
]
write("recovery_head", "change list v2.15 N39: recovery part head_digest = sha256(MMP-RECOVERY-HEAD-v1 NUL || JCS(payload without head_digest)); Common 5.7",
      [{"name": n, "input": {"payload": raw}, "expect": ref.recovery_head_payload(raw)} for n, raw in rh])

# ---- N246: one signed recovery part, three paths (executor install, server import, VerifySource) must agree
RA = dict(revocation_seq=31, checkpoint=True, checkpoint_set="0193f0a2-7c1e-7d40-9a51-3c2b8e6f0a11", part=1, parts=1,
          checkpoint_base=0, recovery=True, reason="server recovery 2026-11-18: revocation 25 lost, X declared from incident record",
          items=[dict(kind="task_digest", ref="sha256:" + "a" * 64), dict(kind="task_id", ref="t-backup-legacy")])
RAH = lambda d: ref.recovery_head_payload(_J(d))["head"]
RAM = MODEL_HEAD(dict(seq=31, checkpoint_base=0, part=1, parts=1, items=["task_digest:sha256:" + "a" * 64, "task_id:t-backup-legacy"]), RA["checkpoint_set"])
ra = [
 ("head over the signed payload, reason included: accepted", _J(dict(RA, head_digest=RAH(RA)))),
 ("head in the old model form (fixed members, items as strings, no reason): refused", _J(dict(RA, head_digest=RAM))),
 ("head over the same payload with another reason: refused", _J(dict(RA, head_digest=RAH(dict(RA, reason="other"))))),
 ("head over the payload without its reason: refused", _J(dict(RA, head_digest=RAH({k: v for k, v in RA.items() if k != "reason"})))),
 ("head over the payload with the items in another order: refused", _J(dict(RA, head_digest=RAH(dict(RA, items=list(reversed(RA["items"]))))))),
 ("head over the payload with revocation_seq 32: refused", _J(dict(RA, head_digest=RAH(dict(RA, revocation_seq=32))))),
]
def _agree(raw):
    r = ref.recovery_agreement(raw)
    assert r["executor"] == r["source"], (raw, r)   # the reference's two paths agree, or the generator stops
    return {"result": r["executor"]}
write("recovery_agreement", "N246 (23 Nov): a signed recovery part (payload with reason, head_digest) must get the same answer from the executor's install, the server's import and VerifySource, all computing the head with RecoveryHeadPayload (HLD R191); Common 5.7, Server 6.1 step 5",
      [{"name": n, "input": {"payload": raw}, "expect": _agree(raw)} for n, raw in ra])

# ---- historical import of journal exports (change list v2.16 N41)
HP = [POL(1, "ABC"), POL(2, "BC"), POL(3, "CD")]
HP[1]["checkpoint_anchor"] = dict(set_id="cp-1", parts=["sha256:cp-1-part1"], last_seq=20, head_digest=DG(20))
RH31 = ref.recovery_head_payload(_json.dumps(dict(revocation_seq=31, checkpoint=True, checkpoint_set="cp-r31", part=1, parts=1, checkpoint_base=0,
                                                  recovery=True, reason="vector", items=[dict(kind="task_digest", ref="sha256:" + "b" * 64)])))["head"]
R19 = lambda **k: dict(dict(seq=19, items=TD(18, 19), signers=["A"], trust_root=False, digest=DG(19), prev_digest=DG(18)), **k)
PRV = lambda pv=1, dg=None: dict(seq=18, digest=dg or DG(18), policy_version=pv)
NXT = lambda pv=2, prev=None, seq=20: dict(seq=seq, prev_digest=prev or DG(19), policy_version=pv)
hi = [
 ("19 signed by A, found only in A's journal after A's removal, between stored 18 (policy 1) and 20 (policy 2)", dict(policies=HP, prev=PRV(), next=NXT(), rev=R19())),
 ("19 doesn't link to the stored 20", dict(policies=HP, prev=PRV(), next=NXT(prev="sha256:other19"), rev=R19())),
 ("19's prev_digest isn't the stored 18", dict(policies=HP, prev=PRV(dg="sha256:other18"), next=NXT(), rev=R19())),
 ("19 signed by E, trusted by no policy", dict(policies=HP, prev=PRV(), next=NXT(), rev=R19(signers=["E"]))),
 ("19 signed by A between neighbours recorded under policies 2 and 3 (A not trusted there)", dict(policies=HP, prev=PRV(pv=2), next=NXT(pv=3), rev=R19())),
 ("19 signed by D, trusted only from policy 3, between 18 (policy 1) and 20 (policy 2): refused", dict(policies=HP, prev=PRV(), next=NXT(), rev=R19(signers=["D"]))),
 ("neighbours recovered too (null records): any policy in the chain", dict(policies=HP, prev=PRV(pv=None), next=NXT(pv=None), rev=R19())),
 ("end of history (nothing stored after 19): accepted only through the review", dict(policies=HP, prev=PRV(), next=None, rev=R19())),
 ("revocation at the anchored seq 20 with another digest than the anchor's head", dict(policies=HP, prev=dict(seq=19, digest=DG(19), policy_version=1), next=None,
   rev=dict(seq=20, items=TD(19, 20), signers=["B"], trust_root=False, digest="sha256:other20", prev_digest=DG(19)))),
 ("predecessor 18 not stored (import in seq order)", dict(policies=HP, prev=None, next=NXT(), rev=R19())),
 ("N46: 32 restored after recovery set 31 (predecessor = the recovery set, its head as the link), stored 33 after it",
   dict(policies=HP, prev=dict(seq=31, digest=RH31, policy_version=3), next=dict(seq=33, prev_digest=DG(32), policy_version=3),
        rev=dict(seq=32, items=TD(31, 32), signers=["C"], trust_root=False, digest=DG(32), prev_digest=RH31))),
 ("N46: restored 32 naming another recovery head", dict(policies=HP, prev=dict(seq=31, digest=RH31, policy_version=3), next=dict(seq=33, prev_digest=DG(32), policy_version=3),
        rev=dict(seq=32, items=TD(31, 32), signers=["C"], trust_root=False, digest=DG(32), prev_digest="sha256:" + "2" * 64))),
 ("seq 1 with no prev_digest", dict(policies=HP, prev=None, next=dict(seq=2, prev_digest=DG(1), policy_version=1), rev=dict(seq=1, items=TD(0, 1), signers=["A"], trust_root=False, digest=DG(1), prev_digest=None))),
]
write("historical_import", "change list v2.16 N41: server historical import of mmp-sign export-history envelopes: C2 under some policy between the stored neighbours' records, links on both sides, anchor agreement; stored as recovered; Server 6.1 step 5",
      [{"name": n, "input": i, "expect": ref.verify_historical(i)} for n, i in hi])

