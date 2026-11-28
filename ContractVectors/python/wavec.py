#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Repository: https://github.com/OldNGrumpy/ManageMyPrem

"""Generate webauthn.json and merkle.json test vectors (LLD Common v0.20 3, 4.2, 4.4, 5.9, 6.1-6.6, 12, 13).

Written from the text of the spec, not from the Go library or the approval PoC: its own strict JSON reader,
signing input, WebAuthn assertion verifier, strict DER reader and Merkle tree, using only the standard library and
`cryptography`. Every case carries the expected outcome written by hand; the generator stops unless its own
reference verifier agrees. It writes only these two files and imports no other generator.

Keys are fixed test keys derived from public seeds (never use them for anything else). ES256 signatures are
deterministic (RFC 6979), EdDSA and RS256 (PKCS #1 v1.5) are deterministic by construction, and the RSA test keys are
generated from a seeded prime search, so a second run writes identical files.

Where the spec is silent the conservative reading is taken and marked N79+ (Change list for v2.20).
N97 (Change list for v2.22): sign-in assertions sign LoginChallenge(nonce, host), never server bytes as they are.

Usage: wavec.py <testvectors-dir>      (never pipe the output into head)
"""
import base64, hashlib, json, re, sys, pathlib
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.exceptions import InvalidSignature

# ------------------------------------------------------------------ encodings (Common 3)

B64ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

def b64e(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

def b64d(s):
    """base64url without padding, URL alphabet only, zero trailing bits."""
    if not isinstance(s, str) or any(c not in B64ALPHA for c in s) or len(s) % 4 == 1:
        raise ValueError("base64url")
    b = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if b64e(b) != s: raise ValueError("trailing bits")
    return b

DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

def digest_str(b): return "sha256:" + b.hex()

# ------------------------------------------------------------------ strict JSON reader (Common 3)

class Bad(Exception): pass

def _no_float(_): raise Bad("float")
def _no_const(_): raise Bad("constant")
def _int(s):
    if s == "-0": raise Bad("-0")
    n = int(s)
    if abs(n) > 2**53 - 1: raise Bad("range")
    return n
def _obj(pairs):
    names = [k for k, _ in pairs]
    if len(set(names)) != len(names): raise Bad("duplicate")
    return dict(pairs)

def _walk(v, depth):
    if isinstance(v, str):
        for c in v:
            if 0xD800 <= ord(c) <= 0xDFFF: raise Bad("surrogate")
    elif isinstance(v, (dict, list)):
        if depth + 1 > 16: raise Bad("depth")
        items = v.items() if isinstance(v, dict) else enumerate(v)
        for k, x in items:
            if isinstance(k, str): _walk(k, depth + 1)
            _walk(x, depth + 1)

def strict_json(b):
    try: text = b.decode("utf-8")
    except UnicodeDecodeError: raise Bad("utf8")
    try:
        v = json.loads(text, object_pairs_hook=_obj, parse_float=_no_float, parse_int=_int, parse_constant=_no_const)
    except Bad: raise
    except ValueError: raise Bad("syntax")
    _walk(v, 0)
    return v

def jcs(v):
    """JCS for the values used here (ASCII member names, strings, integers, booleans, objects, arrays)."""
    if v is True: return "true"
    if v is False: return "false"
    if v is None: return "null"
    if isinstance(v, int): return str(v)
    if isinstance(v, str): return json.dumps(v, ensure_ascii=False)
    if isinstance(v, list): return "[" + ",".join(jcs(x) for x in v) + "]"
    return "{" + ",".join(json.dumps(k) + ":" + jcs(v[k]) for k in sorted(v, key=lambda k: k.encode("utf-16-be"))) + "}"

# ------------------------------------------------------------------ envelope basics (Common 4.2)

INST = "0192a3b4-c5d6-7e8f-9a0b-1c2d3e4f5a6b"

def signing_input(typ, ver, inst, payload):
    return b"MMP/" + typ.encode() + b"/v" + str(ver).encode() + b"\x00" + inst.encode() + b"\x00" + payload

def object_digest(env):
    return hashlib.sha256(signing_input(env["type"], env["ver"], env["installation_id"], b64d(env["payload"]))).digest()

# ------------------------------------------------------------------ WebAuthn reference verifier (Common 6)

APPROVER_TYPES = {"APPROVAL", "STANDING_APPROVAL", "DEVICE_RECORD"}
FLAG_UP, FLAG_UV, FLAG_BE, FLAG_BS, FLAG_AT, FLAG_ED = 0x01, 0x04, 0x08, 0x10, 0x40, 0x80
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

class Refuse(Exception):
    def __init__(self, code, why): super().__init__(code + ": " + why); self.code = code

INVALID, ORIGIN, NOT_BOUND = "E_APPROVAL_INVALID", "E_APPROVAL_ORIGIN", "E_APPROVAL_NOT_DEVICE_BOUND"

def strict_der_ecdsa(sig):
    """ECDSA-Sig-Value in DER: SEQUENCE { INTEGER r, INTEGER s }, minimal, positive, nothing after it."""
    def integer(b, i):
        if i + 2 > len(b) or b[i] != 0x02 or b[i + 1] >= 0x80: raise ValueError("integer header")
        n = b[i + 1]; c = b[i + 2:i + 2 + n]
        if n == 0 or len(c) != n: raise ValueError("integer length")
        if c[0] & 0x80: raise ValueError("negative")
        if n > 1 and c[0] == 0 and not (c[1] & 0x80): raise ValueError("non-minimal")
        return int.from_bytes(c, "big"), i + 2 + n
    if len(sig) < 2 or sig[0] != 0x30 or sig[1] >= 0x80 or sig[1] != len(sig) - 2: raise ValueError("sequence")
    r, i = integer(sig, 2)
    s, i = integer(sig, i)
    if i != len(sig): raise ValueError("trailing")
    if not (1 <= r < P256_N and 1 <= s < P256_N): raise ValueError("range")
    return r, s

def check_signature(approver, msg, sig):
    alg = approver["alg"]
    try: pub = serialization.load_der_public_key(b64d(approver["public_key_spki"]))
    except Exception: raise Refuse(INVALID, "public key")
    if alg == -7:
        if not isinstance(pub, ec.EllipticCurvePublicKey) or pub.curve.name != "secp256r1": raise Refuse(INVALID, "ES256 needs a P-256 key")
        try: r, s = strict_der_ecdsa(sig)
        except ValueError: raise Refuse(INVALID, "ES256 signature is not strict DER")
        try: pub.verify(encode_dss_signature(r, s), msg, ec.ECDSA(hashes.SHA256()))
        except InvalidSignature: raise Refuse(INVALID, "ES256 signature")
    elif alg == -8:
        if not isinstance(pub, ed25519.Ed25519PublicKey): raise Refuse(INVALID, "EdDSA needs an Ed25519 key")
        if len(sig) != 64: raise Refuse(INVALID, "EdDSA signature length")
        try: pub.verify(sig, msg)
        except InvalidSignature: raise Refuse(INVALID, "EdDSA signature")
    elif alg == -257:
        if not isinstance(pub, rsa.RSAPublicKey): raise Refuse(INVALID, "RS256 needs an RSA key")
        if pub.key_size < 2048: raise Refuse(INVALID, "RSA key below 2048 bits")   # N84
        if len(sig) != (pub.key_size + 7) // 8: raise Refuse(INVALID, "RS256 signature length")
        try: pub.verify(sig, msg, padding.PKCS1v15(), hashes.SHA256())
        except InvalidSignature: raise Refuse(INVALID, "RS256 signature")
    else:
        raise Refuse(INVALID, "unsupported COSE alg")

def verify_assertion(entry, approvers, rules, kind, role, challenge, stored):
    """One WebAuthn signature entry (Common 6.2). Returns a result dict or raises Refuse.
    kind None is a sign-in (N97): no role, any origin of rules["origins"], no device-bound rule."""
    # 0. Entry shape (4.1, 4.4; N86): the three assertion members present, no `sig`, strict base64url.
    for m in ("authenticator_data", "client_data_json", "signature"):
        if not entry.get(m): raise Refuse(INVALID, "missing " + m)
    if entry.get("sig"): raise Refuse(INVALID, "a webauthn entry has no sig member")
    try:
        ad = b64d(entry["authenticator_data"]); cdj = b64d(entry["client_data_json"]); sig = b64d(entry["signature"])
        if entry.get("user_handle"): b64d(entry["user_handle"])
    except ValueError: raise Refuse(INVALID, "base64url")
    # 1. Key and role.
    who = next((a for a in approvers if a["key_id"] == entry.get("key_id")), None)
    if who is None: raise Refuse(INVALID, "unknown approver key")
    if who["key_id"] != "wa:" + hashlib.sha256(b64d(who["credential_id"])).hexdigest()[:32]:
        raise Refuse(INVALID, "key_id is not derived from credential_id")   # N82
    if kind is not None and role not in who["roles"]: raise Refuse(INVALID, "role not granted")
    # 2. Client data: strict parse, unknown members ignored, case-sensitive names (N79).
    try: cd = strict_json(cdj)
    except Bad: raise Refuse(INVALID, "client data does not parse strictly")
    if not isinstance(cd, dict): raise Refuse(INVALID, "client data is not an object")
    if cd.get("type") != "webauthn.get": raise Refuse(INVALID, "client data type")
    if cd.get("challenge") != b64e(challenge): raise Refuse(INVALID, "challenge")
    if kind is None: allowed = [o for src in rules["origins"] for o in rules["origins"][src]]   # D15: both origins sign in
    else: allowed = [o for src in rules["allowed"].get(kind, []) for o in rules["origins"].get(src, [])]
    if not isinstance(cd.get("origin"), str) or cd["origin"] not in allowed: raise Refuse(ORIGIN, "origin")
    if "crossOrigin" in cd and cd["crossOrigin"] is not False: raise Refuse(ORIGIN, "crossOrigin")   # N81
    # 3. Authenticator data: fixed 37-byte header only.
    if len(ad) < 37: raise Refuse(INVALID, "authenticator data too short")
    flags = ad[32]
    if flags & FLAG_AT: raise Refuse(INVALID, "AT set in an assertion")
    if bool(flags & FLAG_ED) != (len(ad) > 37): raise Refuse(INVALID, "extension data without ED or ED without data")   # N80
    if ad[:32] != hashlib.sha256(rules["rp_id"].encode()).digest(): raise Refuse(INVALID, "rpIdHash")
    if not flags & FLAG_UP: raise Refuse(INVALID, "UP")
    if not flags & FLAG_UV: raise Refuse(INVALID, "UV")
    if flags & FLAG_BS and not flags & FLAG_BE: raise Refuse(INVALID, "BS without BE")   # N83
    if rules["require_device_bound"] and kind is not None:
        if not who["device_bound"]: raise Refuse(NOT_BOUND, "approver key not registered device-bound")
        if flags & (FLAG_BE | FLAG_BS): raise Refuse(NOT_BOUND, "BE or BS set")
    # 4. Signature over authenticatorData || SHA-256(clientDataJSON), algorithm bound to the registered key.
    check_signature(who, ad + hashlib.sha256(cdj).digest(), sig)
    # 5. Sign counter: a warning, never a refusal (F2).
    count = int.from_bytes(ad[33:37], "big")
    return {"key_id": who["key_id"], "user_id": who["user_id"], "origin": cd["origin"], "sign_count": count,
            "counter_regression": stored > 0 and count <= stored}

LOGIN_LABEL = b"MMP-LOGIN-v1"

def login_challenge(nonce, host):
    """N97: SHA-256("MMP-LOGIN-v1" || 0x00 || nonce || host); nonce 32 bytes, host printable ASCII without
    spaces, lowercased. Raises ValueError("nonce"|"host")."""
    if not isinstance(nonce, bytes) or len(nonce) != 32: raise ValueError("nonce")
    if not host or any(not (0x21 <= ord(c) <= 0x7E) for c in host): raise ValueError("host")
    return hashlib.sha256(LOGIN_LABEL + b"\x00" + nonce + host.lower().encode("ascii")).digest()

def verify_login(entry, approvers, rules, nonce, host, stored):
    """A native or browser sign-in assertion (N97): {code, entries, valid_keys} like verify_envelope."""
    out = {"code": "", "entries": [], "valid_keys": []}
    try:
        ch = login_challenge(nonce, host)
        res = verify_assertion(entry, approvers, rules, None, None, ch, stored)
    except ValueError:
        out["code"] = INVALID; return out
    except Refuse as r:
        out["code"] = r.code; out["entries"] = [{"key_id": entry.get("key_id"), "code": r.code}]; return out
    out["entries"] = [dict(res, code="")]; out["valid_keys"] = [res["key_id"]]
    return out

def purpose(typ, payload_bytes):
    """kind (origin rule) and role (approver role) of an envelope that takes approver signatures; N85."""
    if typ == "STANDING_APPROVAL": return "standing_approval", "standing", None
    if typ == "DEVICE_RECORD": return "device_record", "device_record", None
    try: p = strict_json(payload_bytes)
    except Bad: raise Refuse("E_NONCANONICAL", "payload")
    if not isinstance(p, dict) or p.get("role") not in ("approve", "request") or not isinstance(p.get("subject"), dict):
        raise Refuse("E_SCHEMA", "role or subject")
    sub = p["subject"]
    if set(sub) == {"job_digest"}: kind = "job"
    elif set(sub) == {"batch_root", "count"}: kind = "batch"
    else: raise Refuse("E_SCHEMA", "subject")
    return kind, p["role"], p.get("user_id")

def verify_envelope(env, approvers, rules, counters):
    """WebAuthn entries of one envelope: {code, entries, valid_keys}."""
    out = {"code": "", "entries": [], "valid_keys": []}
    if env["type"] not in APPROVER_TYPES: return out          # 4.4: ignored in other types
    # N88: in STANDING_APPROVAL and DEVICE_RECORD a failing entry doesn't count and doesn't refuse; the caller
    # applies the threshold to valid_keys.
    try: kind, role, user = purpose(env["type"], b64d(env["payload"]))
    except Refuse as r: out["code"] = r.code; return out
    sigs = env["sigs"]
    if env["type"] == "APPROVAL" and (len(sigs) != 1 or sigs[0].get("alg") != "webauthn"):
        out["code"] = INVALID; return out                     # 5.9: exactly one WebAuthn entry
    challenge = object_digest(env)
    valid = []
    for s in sigs:
        if s.get("alg") != "webauthn": continue
        try:
            res = verify_assertion(s, approvers, rules, kind, role, challenge, counters.get(s.get("key_id"), 0))
            out["entries"].append(dict(res, code=""))
            valid.append(res)
        except Refuse as r:
            out["entries"].append({"key_id": s.get("key_id"), "code": r.code})
    if env["type"] == "APPROVAL":
        e = out["entries"][0]
        if e["code"]: out["code"] = e["code"]
        elif e["user_id"] != user: out["code"] = INVALID      # 5.9: user_id must match the key's approver
        else: out["valid_keys"] = [e["key_id"]]
        return out
    out["valid_keys"] = sorted({v["key_id"] for v in valid})
    return out

# ------------------------------------------------------------------ Merkle reference (Common 6.5, 13)

MAX_LEAVES, MAX_PROOF = 10000, 14

def m_leaf(d): return hashlib.sha256(b"\x00" + d).digest()
def m_node(l, r): return hashlib.sha256(b"\x01" + l + r).digest()

def m_levels(leaves):
    levels = [leaves]
    while len(levels[-1]) > 1:
        cur = levels[-1]
        levels.append([m_node(cur[i], cur[i + 1]) if i + 1 < len(cur) else cur[i] for i in range(0, len(cur), 2)])
    return levels

def m_build(jobs):
    """jobs: [{job_id, digest}] -> (order, root, proofs) or raises ValueError(reason)."""
    if not jobs: raise ValueError("empty")
    if len(jobs) > MAX_LEAVES: raise ValueError("too_many")
    for j in jobs:
        if not isinstance(j.get("job_id"), str) or not UUID_RE.match(j["job_id"]): raise ValueError("bad_job_id")
        if not isinstance(j.get("digest"), str) or not DIGEST_RE.match(j["digest"]): raise ValueError("bad_digest")
    if len({j["job_id"] for j in jobs}) != len(jobs): raise ValueError("duplicate_job_id")
    if len({j["digest"] for j in jobs}) != len(jobs): raise ValueError("duplicate_digest")    # N87
    order = sorted(jobs, key=lambda j: j["job_id"].encode())
    levels = m_levels([m_leaf(bytes.fromhex(j["digest"][7:])) for j in order])
    proofs = []
    for i in range(len(order)):
        p, pos = [], i
        for lv in levels[:-1]:
            if pos ^ 1 < len(lv): p.append(digest_str(lv[pos ^ 1]))
            pos //= 2
        proofs.append(p)
    return [j["job_id"] for j in order], digest_str(levels[-1][0]), proofs

def m_expected_len(index, count):
    n, size, pos = 0, count, index
    while size > 1:
        if pos ^ 1 < size: n += 1
        pos //= 2; size = (size + 1) // 2
    return n

def m_verify(job_digest, bp, subject):
    """Returns "" or the reason; every refusal is E_APPROVAL_INVALID."""
    if not (isinstance(job_digest, str) and DIGEST_RE.match(job_digest) and isinstance(bp.get("root"), str)
            and DIGEST_RE.match(bp["root"]) and isinstance(bp.get("proof"), list)
            and all(isinstance(x, str) and DIGEST_RE.match(x) for x in bp["proof"])
            and type(bp.get("index")) is int and type(bp.get("count")) is int):
        return "format"
    if bp["root"] != subject["batch_root"]: return "root_mismatch"
    if bp["count"] != subject["count"]: return "count_mismatch"                 # F5
    if not 1 <= bp["count"] <= MAX_LEAVES: return "count_range"
    if not 0 <= bp["index"] < bp["count"]: return "index_range"
    if len(bp["proof"]) != m_expected_len(bp["index"], bp["count"]): return "proof_length"
    h, pos, size, k = m_leaf(bytes.fromhex(job_digest[7:])), bp["index"], bp["count"], 0
    while size > 1:
        if pos ^ 1 < size:
            sib = bytes.fromhex(bp["proof"][k][7:]); k += 1
            h = m_node(h, sib) if pos % 2 == 0 else m_node(sib, h)
        pos //= 2; size = (size + 1) // 2
    return "" if digest_str(h) == bp["root"] else "mismatch"

# ------------------------------------------------------------------ fixed test keys

def seed(label): return hashlib.sha256(b"mmp-test-wa-" + label.encode()).digest()

def p256(label):
    return ec.derive_private_key(int.from_bytes(seed(label), "big") % (P256_N - 1) + 1, ec.SECP256R1())

def p384(label):
    n384 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
    return ec.derive_private_key(int.from_bytes(hashlib.sha512(seed(label)).digest(), "big") % (n384 - 1) + 1, ec.SECP384R1())

def edkey(label): return ed25519.Ed25519PrivateKey.from_private_bytes(seed(label))

class _Stream:
    def __init__(self, label): self.label, self.n = label, 0
    def bits(self, k):
        out = b""
        while len(out) * 8 < k:
            out += hashlib.sha256(seed(self.label) + self.n.to_bytes(8, "big")).digest(); self.n += 1
        return int.from_bytes(out, "big") >> (len(out) * 8 - k)

def _probable_prime(n, st):
    if n % 2 == 0: return False
    for p in (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47):
        if n % p == 0: return n == p
    d, r = n - 1, 0
    while d % 2 == 0: d //= 2; r += 1
    for _ in range(40):
        a = st.bits(n.bit_length() - 1) % (n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1): continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1: break
        else: return False
    return True

def rsakey(label, bits):
    st, e = _Stream(label), 65537
    def prime():
        while True:
            c = st.bits(bits // 2) | (3 << (bits // 2 - 2)) | 1
            if (c - 1) % e and _probable_prime(c, st): return c
    p = prime(); q = prime()
    while q == p: q = prime()
    n, phi = p * q, (p - 1) * (q - 1)
    d = pow(e, -1, phi)
    return rsa.RSAPrivateNumbers(p, q, d, rsa.rsa_crt_dmp1(d, p), rsa.rsa_crt_dmq1(d, q), rsa.rsa_crt_iqmp(p, q),
                                 rsa.RSAPublicNumbers(e, n)).private_key()

def spki(priv):
    return priv.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

def wa_sign(priv, alg, msg):
    if alg == -7: return priv.sign(msg, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    if alg == -8: return priv.sign(msg)
    return priv.sign(msg, padding.PKCS1v15(), hashes.SHA256())

# ------------------------------------------------------------------ WebAuthn vectors

RP = "mmp.example.com"
BROWSER, CLIENT = "https://mmp.example.com", "mmp-approve:"
ORIGINS = {"browser": [BROWSER], "client": [CLIENT]}
KINDS = ("job", "batch", "standing_approval", "device_record")
RULE_SETS = {
    "simple": {"rp_id": RP, "origins": ORIGINS, "allowed": {k: ["browser", "client"] for k in KINDS}, "require_device_bound": False},
    "hardened": {"rp_id": RP, "origins": ORIGINS, "allowed": {k: ["client"] for k in KINDS}, "require_device_bound": False},
    "device_bound": {"rp_id": RP, "origins": ORIGINS, "allowed": {k: ["browser", "client"] for k in KINDS}, "require_device_bound": True},
    "batch_client_only": {"rp_id": RP, "origins": ORIGINS,
                          "allowed": {"job": ["browser", "client"], "batch": ["client"], "standing_approval": ["client"], "device_record": ["client"]},
                          "require_device_bound": False},
}

def uid(n): return "0193a000-0000-7000-8000-%012x" % n

def make_approvers():
    spec = [  # name, key, alg, user, roles, device_bound, key_id from another credential
        ("alice", p256("alice"), -7, uid(1), ["approve", "request", "standing"], True, False),
        ("bob", edkey("bob"), -8, uid(2), ["approve", "standing", "device_record"], False, False),
        ("carol", rsakey("carol", 2048), -257, uid(3), ["approve"], True, False),
        ("dave", rsakey("dave", 1024), -257, uid(4), ["approve"], True, False),
        ("erin", p384("erin"), -7, uid(5), ["approve"], True, False),
        ("frank", p256("frank"), -8, uid(6), ["approve"], True, False),
        ("grace", p256("grace"), -7, uid(7), ["approve"], True, True),
        ("heidi", p256("heidi"), -36, uid(8), ["approve"], True, False),
    ]
    keys, approvers = {}, []
    for name, priv, alg, user, roles, bound, foreign in spec:
        cred = hashlib.sha256(b"mmp-test-credential-" + name.encode()).digest()[:20]
        kid = "wa:" + hashlib.sha256(cred if not foreign else cred + b"x").hexdigest()[:32]
        approvers.append({"key_id": kid, "user_id": user, "display_name": name, "credential_id": b64e(cred), "alg": alg,
                          "public_key_spki": b64e(spki(priv)), "device_bound": bound, "roles": roles})
        keys[name] = {"priv": priv, "alg": alg, "key_id": kid, "user": user}
    m = p256("mallory")
    keys["mallory"] = {"priv": m, "alg": -7, "user": uid(9),
                       "key_id": "wa:" + hashlib.sha256(b"mmp-test-credential-mallory").hexdigest()[:32]}
    return keys, approvers

def client_data(challenge_b64, origin=CLIENT, typ="webauthn.get", cross=None, extra=""):
    s = '{"type":%s,"challenge":%s,"origin":%s' % (json.dumps(typ), json.dumps(challenge_b64), json.dumps(origin))
    if cross is not None: s += ',"crossOrigin":' + cross
    return (s + extra + "}").encode()

def auth_data(rp=RP, flags=FLAG_UP | FLAG_UV, count=1, ext=b""):
    return hashlib.sha256(rp.encode()).digest() + bytes([flags]) + count.to_bytes(4, "big") + ext

JOB_DIGEST = digest_str(hashlib.sha256(b"mmp-test-job-1").digest())
BATCH_ROOT = digest_str(hashlib.sha256(b"mmp-test-batch-root").digest())

def approval_payload(role="approve", user=uid(1), subject=None):
    return {"approval_id": "0193a100-0000-7000-8000-000000000001", "created_at": 1763550000, "expires_at": 1763553600,
            "role": role, "subject": subject or {"job_digest": JOB_DIGEST}, "user_id": user}

STANDING = {"device_ids": ["0193a200-0000-7000-8000-000000000001"], "max_jobs_per_device_per_day": 2,
            "purpose": "nightly package check", "standing_id": "0193a300-0000-7000-8000-000000000001",
            "tasks": [{"task_id": "pkg.list_updates"}], "valid_from": 1763550000, "valid_until": 1764000000}
DEVICE_RECORD = {"classes": ["linux-server"], "device_id": "0193a200-0000-7000-8000-000000000001"}

def envelope(typ, payload):
    return {"type": typ, "ver": 1, "installation_id": INST, "payload": b64e(jcs(payload).encode()), "sigs": []}

def entry(keys, name, env, origin=CLIENT, cd=None, ad=None, signed=None, sig=None, key_id=None, challenge=None, **extra):
    """A WebAuthn entry over env's object digest. cd/ad replace the bytes; signed replaces the signed message."""
    k = keys[name]
    ch = challenge if challenge is not None else object_digest(env)
    cdj = cd if cd is not None else client_data(b64e(ch), origin)
    adb = ad if ad is not None else auth_data()
    msg = signed(adb, cdj) if signed else adb + hashlib.sha256(cdj).digest()
    sg = sig(k, msg) if sig else wa_sign(k["priv"], k["alg"], msg)
    e = {"alg": "webauthn", "key_id": key_id or k["key_id"], "authenticator_data": b64e(adb),
         "client_data_json": b64e(cdj), "signature": b64e(sg)}
    e.update(extra)
    return e

def der(r, s):
    def i(x):
        b = x.to_bytes((x.bit_length() + 8) // 8, "big")
        return b"\x02" + bytes([len(b)]) + b
    body = i(r) + i(s)
    return b"\x30" + bytes([len(body)]) + body

def webauthn_cases():
    keys, approvers = make_approvers()
    C = []
    def case(name, env, code, rules="simple", counters=None, note="", aset="synthetic"):
        C.append((name, env, code, rules, counters or {}, note, aset))
    def appr(**kw): return envelope("APPROVAL", approval_payload(**kw))
    def one(name="alice", payload=None, **kw):
        env = appr(**(payload or {}))
        env["sigs"] = [entry(keys, name, env, **kw)]
        return env
    A, B, R = "alice", "bob", "carol"

    # valid
    case("es256_client_valid", one(), "")
    case("es256_browser_valid", one(origin=BROWSER), "", note="browser origin allowed in simple mode")
    e = appr(); e["sigs"] = [entry(keys, A, e, cd=client_data(b64e(object_digest(e)), BROWSER, cross="false"))]
    case("browser_crossorigin_false_valid", e, "", note="crossOrigin present and false, as Chrome sends it")
    case("eddsa_valid", one(B, {"user": uid(2)}), "")
    case("rs256_valid", one(R, {"user": uid(3)}), "")
    case("batch_subject_valid", one(payload={"subject": {"batch_root": BATCH_ROOT, "count": 3}}), "")
    case("request_role_valid", one(payload={"role": "request"}), "")
    e = appr(); e["sigs"] = [entry(keys, A, e, cd=client_data(b64e(object_digest(e)), extra=',"other_keys_can_be_added_here":"do not compare clientDataJSON against a template"'))]
    case("extra_client_data_member_ignored", e, "", note="unknown client data members are ignored (Common 3)")
    e = appr(); e["sigs"] = [entry(keys, A, e, user_handle=b64e(b"alice-handle"))]
    case("user_handle_present_valid", e, "")
    C_ed = appr(); C_ed["sigs"] = [entry(keys, A, C_ed, ad=auth_data(flags=FLAG_UP | FLAG_UV | FLAG_ED, ext=bytes.fromhex("a16b6372656450726f7465637402")))]
    case("ed_flag_with_extensions_valid", C_ed, "", note="extension data is signed and otherwise ignored")
    e = appr(); e["sigs"] = [entry(keys, A, e, ad=auth_data(flags=FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS, count=0))]
    case("synced_passkey_simple_valid", e, "", note="BE=1, BS=1, counter 0: accepted while require_device_bound is off")
    case("device_bound_valid", one(), "", rules="device_bound")

    # signature algorithms and encodings
    def high_s(k, msg):
        r, s = decode_dss_signature(wa_sign(k["priv"], -7, msg)); return der(r, P256_N - s)
    case("es256_high_s_valid", one(sig=high_s), "", note="low-S is not required (WebAuthn)")
    def raw_rs(k, msg):
        r, s = decode_dss_signature(wa_sign(k["priv"], -7, msg)); return r.to_bytes(32, "big") + s.to_bytes(32, "big")
    case("es256_raw_r_s_refused", one(sig=raw_rs), "E_APPROVAL_INVALID", note="WebAuthn ES256 signatures are DER")
    def nonminimal(k, msg):
        r, s = decode_dss_signature(wa_sign(k["priv"], -7, msg))
        rb = b"\x00" + r.to_bytes((r.bit_length() + 8) // 8, "big")
        sb = s.to_bytes((s.bit_length() + 8) // 8, "big")
        body = b"\x02" + bytes([len(rb)]) + rb + b"\x02" + bytes([len(sb)]) + sb
        return b"\x30" + bytes([len(body)]) + body
    case("es256_der_nonminimal_refused", one(sig=nonminimal), "E_APPROVAL_INVALID", note="an extra leading zero in r")
    case("es256_der_trailing_byte_refused", one(sig=lambda k, m: wa_sign(k["priv"], -7, m) + b"\x00"), "E_APPROVAL_INVALID")
    L = 2**252 + 27742317777372353535851937790883648493
    def s_plus_l(k, msg):
        sg = wa_sign(k["priv"], -8, msg); s = int.from_bytes(sg[32:], "little") + L
        return sg[:32] + s.to_bytes(32, "little")
    case("eddsa_s_plus_l_refused", one(B, {"user": uid(2)}, sig=s_plus_l), "E_APPROVAL_INVALID", note="non-canonical S")
    case("rs256_1024_bit_key_refused", one("dave", {"user": uid(4)}), "E_APPROVAL_INVALID", note="RSA keys below 2048 bits (N84)")
    case("es256_alg_with_p384_key_refused", one("erin", {"user": uid(5)}, sig=lambda k, m: k["priv"].sign(m, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))),
         "E_APPROVAL_INVALID", note="COSE -7 is ECDSA with P-256 and SHA-256; a P-384 key doesn't fit the registered alg")
    case("eddsa_alg_with_p256_key_refused", one("frank", {"user": uid(6)}, sig=lambda k, m: wa_sign(k["priv"], -7, m)),
         "E_APPROVAL_INVALID", note="the registered alg decides; the key type must match it")
    case("unsupported_cose_alg_refused", one("heidi", {"user": uid(8)}, sig=lambda k, m: wa_sign(k["priv"], -7, m)), "E_APPROVAL_INVALID", note="-36 (ES512) is not supported")
    case("rs256_signature_by_es256_approver_refused", one(sig=lambda k, m: wa_sign(keys[R]["priv"], -257, m)), "E_APPROVAL_INVALID")

    # what is signed
    case("signed_raw_client_data_refused", one(signed=lambda a, c: a + c), "E_APPROVAL_INVALID", note="must be authData || SHA-256(clientDataJSON)")
    case("signed_hash_of_concatenation_refused", one(signed=lambda a, c: hashlib.sha256(a + c).digest()), "E_APPROVAL_INVALID")
    e = appr(); e["sigs"] = [entry(keys, A, e, signed=lambda a, c, e=e: object_digest(e))]
    case("signed_object_digest_refused", e, "E_APPROVAL_INVALID", note="the authenticator signs authData || SHA-256(clientDataJSON), not the digest itself")
    e = appr(); good = entry(keys, A, e); adb = bytearray(b64d(good["authenticator_data"])); adb[36] ^= 0x07
    good["authenticator_data"] = b64e(bytes(adb)); e["sigs"] = [good]
    case("counter_changed_after_signing_refused", e, "E_APPROVAL_INVALID")
    e = appr(); good = entry(keys, A, e); cdj = b64d(good["client_data_json"]).replace(b'"origin":"mmp-approve:"', b'"origin": "mmp-approve:"')
    good["client_data_json"] = b64e(cdj); e["sigs"] = [good]
    case("client_data_reformatted_after_signing_refused", e, "E_APPROVAL_INVALID", note="the hash is over the exact bytes")

    # key, role, user
    case("unknown_key_refused", one("mallory", {"user": uid(9)}), "E_APPROVAL_INVALID")
    case("key_id_not_from_credential_refused", one("grace", {"user": uid(7)}), "E_APPROVAL_INVALID", note="wa: + SHA-256(credential_id)[0:32] (N82)")
    case("role_not_granted_refused", one(R, {"user": uid(3), "role": "request"}), "E_APPROVAL_INVALID")
    case("user_id_mismatch_refused", one(payload={"user": uid(2)}), "E_APPROVAL_INVALID", note="5.9: user_id must be the key's approver")
    e = appr(); e["sigs"] = [entry(keys, A, e, key_id=keys[B]["key_id"])]
    case("entry_names_other_key_refused", e, "E_APPROVAL_INVALID", note="alice's assertion presented under bob's key_id")
    e = appr(); e["sigs"] = [entry(keys, A, e), entry(keys, A, e)]
    case("approval_two_entries_refused", e, "E_APPROVAL_INVALID", note="5.9: exactly one WebAuthn entry")
    e = appr(); e["sigs"] = [{"alg": "ed25519", "key_id": "ed25519:" + "0" * 32, "sig": b64e(b"\0" * 64)}]
    case("approval_without_webauthn_entry_refused", e, "E_APPROVAL_INVALID")
    e = appr(); e["sigs"] = [entry(keys, A, e)]
    e["sigs"][0]["sig"] = b64e(b"\0" * 64)
    case("entry_with_sig_member_refused", e, "E_APPROVAL_INVALID", note="N86")
    e = appr(); e["sigs"] = [entry(keys, A, e)]; del e["sigs"][0]["signature"]
    case("entry_missing_signature_refused", e, "E_APPROVAL_INVALID")
    e = appr(); e["sigs"] = [entry(keys, A, e)]; e["sigs"][0]["authenticator_data"] += "=="
    case("authenticator_data_padded_refused", e, "E_APPROVAL_INVALID")
    e = appr(); e["sigs"] = [entry(keys, A, e, user_handle="YWxpY2U=")]
    case("user_handle_padded_refused", e, "E_APPROVAL_INVALID", note="N86")

    # client data
    def cdcase(name, cdfn, code, note="", rules="simple"):
        e = appr(); e["sigs"] = [entry(keys, A, e, cd=cdfn(b64e(object_digest(e))))]
        case(name, e, code, rules=rules, note=note)
    other_digest = object_digest(envelope("APPROVAL", approval_payload(subject={"job_digest": digest_str(hashlib.sha256(b"mmp-test-job-2").digest())})))
    cdcase("challenge_other_object_refused", lambda ch: client_data(b64e(other_digest)), "E_APPROVAL_INVALID", note="signed for another approval")
    cdcase("challenge_padded_refused", lambda ch: client_data(ch + "="), "E_APPROVAL_INVALID")
    cdcase("challenge_hex_refused", lambda ch: client_data(b64d(ch).hex()), "E_APPROVAL_INVALID")
    cdcase("challenge_digest_string_refused", lambda ch: client_data(digest_str(b64d(ch))), "E_APPROVAL_INVALID")
    cdcase("type_create_refused", lambda ch: client_data(ch, typ="webauthn.create"), "E_APPROVAL_INVALID")
    cdcase("type_case_variant_member_refused",
           lambda ch: ('{"type":"webauthn.create","Type":"webauthn.get","challenge":"%s","origin":"%s"}' % (ch, CLIENT)).encode(),
           "E_APPROVAL_INVALID", note="member names are case-sensitive: Type is an unknown member, type is webauthn.create")
    cdcase("type_missing_refused", lambda ch: ('{"Type":"webauthn.get","challenge":"%s","origin":"%s"}' % (ch, CLIENT)).encode(), "E_APPROVAL_INVALID")
    cdcase("duplicate_member_refused", lambda ch: ('{"type":"webauthn.get","challenge":"%s","origin":"%s","origin":"%s"}' % (ch, BROWSER, CLIENT)).encode(), "E_APPROVAL_INVALID")
    cdcase("float_member_refused", lambda ch: client_data(ch, extra=',"x":1.5'), "E_APPROVAL_INVALID", note="strict parse, only unknown members are exempt")
    cdcase("client_data_array_refused", lambda ch: ('["webauthn.get","%s","%s"]' % (ch, CLIENT)).encode(), "E_APPROVAL_INVALID")
    cdcase("client_data_trailing_garbage_refused", lambda ch: client_data(ch) + b"x", "E_APPROVAL_INVALID")
    cdcase("origin_not_allowed_refused", lambda ch: client_data(ch, "https://evil.example.com"), "E_APPROVAL_ORIGIN")
    cdcase("origin_case_variant_refused", lambda ch: client_data(ch, "https://MMP.example.com"), "E_APPROVAL_ORIGIN")
    cdcase("origin_trailing_slash_refused", lambda ch: client_data(ch, BROWSER + "/"), "E_APPROVAL_ORIGIN")
    cdcase("origin_with_port_refused", lambda ch: client_data(ch, BROWSER + ":443"), "E_APPROVAL_ORIGIN")
    cdcase("origin_missing_refused", lambda ch: ('{"type":"webauthn.get","challenge":"%s"}' % ch).encode(), "E_APPROVAL_ORIGIN")
    cdcase("browser_origin_hardened_refused", lambda ch: client_data(ch, BROWSER), "E_APPROVAL_ORIGIN", rules="hardened")
    cdcase("client_origin_hardened_valid", lambda ch: client_data(ch, CLIENT), "", rules="hardened")
    cdcase("cross_origin_true_refused", lambda ch: client_data(ch, BROWSER, cross="true"), "E_APPROVAL_ORIGIN")
    cdcase("cross_origin_string_refused", lambda ch: client_data(ch, BROWSER, cross='"false"'), "E_APPROVAL_ORIGIN", note="only absent or JSON false (N81)")
    cdcase("cross_origin_null_refused", lambda ch: client_data(ch, BROWSER, cross="null"), "E_APPROVAL_ORIGIN", note="N81")
    e = appr(subject={"batch_root": BATCH_ROOT, "count": 3})
    e["sigs"] = [entry(keys, A, e, origin=BROWSER)]
    case("batch_browser_origin_not_allowed_refused", e, "E_APPROVAL_ORIGIN", rules="batch_client_only", note="origins are per kind: job allows browser, batch doesn't")
    case("job_browser_origin_allowed_valid", one(origin=BROWSER), "", rules="batch_client_only")

    # authenticator data
    def adcase(name, ad, code, note="", rules="simple", who=A, pl=None):
        e = appr(**(pl or {})); e["sigs"] = [entry(keys, who, e, ad=ad)]
        case(name, e, code, rules=rules, note=note)
    adcase("rpid_hash_other_domain_refused", auth_data(rp="example.com"), "E_APPROVAL_INVALID")
    adcase("rpid_hash_of_origin_refused", auth_data(rp=BROWSER), "E_APPROVAL_INVALID", note="the RP ID is a domain, not the origin")
    adcase("up_missing_refused", auth_data(flags=FLAG_UV), "E_APPROVAL_INVALID")
    adcase("uv_missing_refused", auth_data(flags=FLAG_UP), "E_APPROVAL_INVALID")
    adcase("at_flag_set_refused", auth_data(flags=FLAG_UP | FLAG_UV | FLAG_AT), "E_APPROVAL_INVALID", note="no attested credential data in an assertion")
    adcase("ed_flag_without_data_refused", auth_data(flags=FLAG_UP | FLAG_UV | FLAG_ED), "E_APPROVAL_INVALID", note="N80")
    adcase("trailing_bytes_without_ed_refused", auth_data(ext=b"\xa0"), "E_APPROVAL_INVALID", note="N80")
    adcase("authenticator_data_36_bytes_refused", auth_data()[:36], "E_APPROVAL_INVALID")
    adcase("bs_without_be_refused", auth_data(flags=FLAG_UP | FLAG_UV | FLAG_BS), "E_APPROVAL_INVALID", note="N83")
    adcase("be_set_device_bound_refused", auth_data(flags=FLAG_UP | FLAG_UV | FLAG_BE), "E_APPROVAL_NOT_DEVICE_BOUND", rules="device_bound")
    adcase("be_bs_set_device_bound_refused", auth_data(flags=FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS, count=0), "E_APPROVAL_NOT_DEVICE_BOUND", rules="device_bound")
    adcase("key_not_registered_device_bound_refused", auth_data(), "E_APPROVAL_NOT_DEVICE_BOUND", rules="device_bound", who=B,
           pl={"user": uid(2)}, note="6.6: approver entry device_bound false, even with BE = 0")
    adcase("be_set_simple_valid", auth_data(flags=FLAG_UP | FLAG_UV | FLAG_BE), "")

    # sign counter (F2): never a refusal
    def ctr(name, stored, new, note=""):
        e = appr(); e["sigs"] = [entry(keys, A, e, ad=auth_data(count=new))]
        case(name, e, "", counters={keys[A]["key_id"]: stored}, note=note)
    ctr("counter_increase", 7, 8)
    ctr("counter_equal_warns", 7, 7, note="accepted, W_COUNTER_REGRESSION")
    ctr("counter_lower_warns", 10, 5, note="accepted, W_COUNTER_REGRESSION (out-of-order delivery or a clone)")
    ctr("counter_zero_after_nonzero_warns", 10, 0)
    ctr("counter_zero_both", 0, 0, note="counter 0 gives no clone signal")
    ctr("counter_first_use", 0, 4294967295, note="the counter is unsigned 32-bit big-endian")

    # standing approvals and device records (several entries; counted by the caller)
    e = envelope("STANDING_APPROVAL", STANDING); e["sigs"] = [entry(keys, A, e), entry(keys, B, e)]
    case("standing_two_approvers", e, "")
    e = envelope("STANDING_APPROVAL", STANDING); e["sigs"] = [entry(keys, R, e), entry(keys, B, e)]
    case("standing_entry_without_role", e, "", note="carol lacks the standing role: her entry doesn't count, bob's does")
    e = envelope("STANDING_APPROVAL", STANDING); e["sigs"] = [entry(keys, B, e), entry(keys, B, e)]
    case("standing_same_key_twice_counts_once", e, "")
    e = envelope("STANDING_APPROVAL", STANDING); e["sigs"] = [entry(keys, A, e, origin=BROWSER), entry(keys, B, e)]
    case("standing_hardened_browser_entry", e, "", rules="hardened", note="alice's browser entry doesn't count in hardened mode")
    e = envelope("STANDING_APPROVAL", STANDING)
    e["sigs"] = [{"alg": "ed25519", "key_id": "ed25519:" + "0" * 32, "sig": b64e(b"\0" * 64)}, entry(keys, B, e)]
    case("standing_non_webauthn_entry_skipped", e, "")
    e = envelope("DEVICE_RECORD", DEVICE_RECORD); e["sigs"] = [entry(keys, B, e)]
    case("device_record_valid", e, "")
    e = envelope("DEVICE_RECORD", DEVICE_RECORD); e["sigs"] = [entry(keys, A, e)]
    case("device_record_role_missing", e, "", note="alice lacks device_record: no valid key")
    e = envelope("DEVICE_RECORD", DEVICE_RECORD); sp = envelope("STANDING_APPROVAL", STANDING)
    e["sigs"] = [entry(keys, B, e, challenge=object_digest(sp))]
    case("device_record_signed_for_other_object", e, "", note="challenge of another envelope: no valid key")
    e = envelope("JOB", {"job_id": "0193a400-0000-7000-8000-000000000001"}); e["sigs"] = [entry(keys, A, e)]
    case("job_type_webauthn_entry_ignored", e, "", note="4.4: a webauthn entry in a type that takes no approver signatures is ignored")

    rec_approvers = recorded_cases(case)
    sets = {"synthetic": approvers, "recorded": rec_approvers}
    out = []
    for name, env, code, rules, counters, note, aset in C:
        got = verify_envelope(env, sets[aset], RULE_SETS[rules], counters)
        assert got["code"] == code, (name, got, code)
        if code == "" and env["type"] == "APPROVAL":
            assert got["valid_keys"], (name, got)
        raw = jcs(env).encode()
        c = {"name": name, "input": {"envelope_b64": b64e(raw), "installation_id": env["installation_id"],
                                     "approvers": aset, "rules": rules, "counters": counters}, "expect": got}
        if note: c["note"] = note
        out.append(c)
    out += login_cases(keys, approvers)
    return out, sets

# ------------------------------------------------------------------ sign-in separated from approval (N97)

HOST = "mmp.example.com"
NONCE = hashlib.sha256(b"mmp-test-login-nonce-1").digest()

def login_cases(keys, approvers):
    out = []
    def lc(name, nonce, host, want, note=""):
        try: got = {"challenge": digest_str(login_challenge(nonce, host))}
        except ValueError as e: got = {"error": str(e)}
        assert (got.get("error") == want) if want in ("nonce", "host") else got.get("challenge") == want, (name, got)
        c = {"name": name, "input": {"login_challenge": {"nonce_b64": b64e(nonce), "host": host}}, "expect": got}
        if note: c["note"] = note
        out.append(c)
    # hand-computed: SHA-256 over the label, a zero byte, the nonce and the lowercase host
    ref = digest_str(hashlib.sha256(b"MMP-LOGIN-v1\x00" + NONCE + b"mmp.example.com").digest())
    lc("login_challenge_valid", NONCE, HOST, ref)
    lc("login_challenge_host_lowercased", NONCE, "MMP.Example.COM", ref, note="the host is compared as lowercase ASCII")
    lc("login_challenge_nonce_31_refused", NONCE[:31], HOST, "nonce")
    lc("login_challenge_nonce_33_refused", NONCE + b"\x00", HOST, "nonce")
    lc("login_challenge_empty_host_refused", NONCE, "", "host")
    lc("login_challenge_non_ascii_host_refused", NONCE, "mmp.ex\u00e4mple.com", "host")
    lc("login_challenge_host_with_space_refused", NONCE, "mmp example.com", "host")
    assert ref != digest_str(NONCE)

    def login(name, ent, code, nonce=NONCE, host=HOST, rules="simple", counters=None, note="", regression=None):
        got = verify_login(ent, approvers, RULE_SETS[rules], nonce, host, (counters or {}).get(ent.get("key_id"), 0))
        assert got["code"] == code, (name, got, code)
        if regression is not None: assert got["entries"][0]["counter_regression"] is regression, name
        c = {"name": name, "input": {"login": {"entry": ent, "nonce_b64": b64e(nonce), "host": host},
                                     "approvers": "synthetic", "rules": rules, "counters": counters or {}}, "expect": got}
        if note: c["note"] = note
        out.append(c)
    def env_case(name, env, code, rules="simple", note=""):
        got = verify_envelope(env, approvers, RULE_SETS[rules], {})
        assert got["code"] == code, (name, got, code)
        c = {"name": name, "input": {"envelope_b64": b64e(jcs(env).encode()), "installation_id": env["installation_id"],
                                     "approvers": "synthetic", "rules": rules, "counters": {}}, "expect": got}
        if note: c["note"] = note
        out.append(c)
    A, B = "alice", "bob"
    LCH = login_challenge(NONCE, HOST)
    def sent(name="alice", ch=LCH, **kw): return entry(keys, name, None, challenge=ch, **kw)
    login("signin_client_valid", sent(), "", note="mmp-approve: challenge = LoginChallenge(nonce, host)")
    login("signin_browser_valid", sent(origin=BROWSER), "")
    login("signin_browser_hardened_valid", sent(origin=BROWSER), "", rules="hardened", note="D15: sign-in accepts both origins; hardened approvals don't")
    login("signin_eddsa_valid", sent(B), "")
    login("signin_host_configured_uppercase_valid", sent(), "", host="MMP.EXAMPLE.COM")
    login("signin_other_host_refused", sent(ch=login_challenge(NONCE, "evil.example.com")), "E_APPROVAL_INVALID")
    login("signin_other_nonce_refused", sent(ch=login_challenge(hashlib.sha256(b"other").digest(), HOST)), "E_APPROVAL_INVALID")
    login("signin_raw_nonce_refused", sent(ch=NONCE), "E_APPROVAL_INVALID", note="the old D15 form: the server's nonce signed as is")
    login("signin_without_label_refused", sent(ch=hashlib.sha256(b"\x00" + NONCE + HOST.encode()).digest()), "E_APPROVAL_INVALID")
    login("signin_bad_nonce_length_refused", sent(), "E_APPROVAL_INVALID", nonce=NONCE[:16])
    login("signin_unknown_key_refused", sent("mallory"), "E_APPROVAL_INVALID")
    login("signin_foreign_origin_refused", sent(origin="https://evil.example.com"), "E_APPROVAL_ORIGIN")
    login("signin_uv_missing_refused", sent(ad=auth_data(flags=FLAG_UP)), "E_APPROVAL_INVALID")
    login("signin_type_create_refused", sent(cd=client_data(b64e(LCH), typ="webauthn.create")), "E_APPROVAL_INVALID")
    login("signin_synced_key_device_bound_policy_valid", sent(B, ad=auth_data(flags=FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS)), "",
          rules="device_bound", note="require_device_bound is an approval rule (6.6); sign-in doesn't apply it")
    login("signin_counter_regression_warns", sent(ad=auth_data(count=3)), "", counters={keys[A]["key_id"]: 9}, regression=True)

    # approval assertion presented as a sign-in
    appr_env = envelope("APPROVAL", approval_payload())
    appr_env["sigs"] = [entry(keys, A, appr_env)]
    D = object_digest(appr_env)
    login("approval_assertion_as_signin_refused", appr_env["sigs"][0], "E_APPROVAL_INVALID",
          note="its challenge is the object digest, not LoginChallenge(nonce, host)")
    # the attack (review 13 #1): a compromised server sends an approval's object digest as the sign-in nonce
    login("attack_digest_nonce_signin_valid", sent(ch=login_challenge(D, HOST)), "", nonce=D,
          note="mmp-approve hashes the server's bytes into the login challenge, so the sign-in is just a sign-in")
    e = envelope("APPROVAL", approval_payload()); e["sigs"] = [sent(ch=login_challenge(D, HOST))]
    assert object_digest(e) == D
    env_case("attack_signin_assertion_as_approval_refused", e, "E_APPROVAL_INVALID",
             note="N97: a sign-in assertion over LoginChallenge(digest, host) is never valid for the approval with that digest")
    raw = sent(ch=D)
    login("attack_raw_digest_as_signin_refused", raw, "E_APPROVAL_INVALID", nonce=D,
          note="an assertion over the raw digest is not a sign-in: its challenge isn't the login hash")
    e = envelope("APPROVAL", approval_payload()); e["sigs"] = [raw]
    env_case("attack_raw_digest_as_approval_accepted", e, "",
             note="the library can't tell this from a real approval: it IS a valid approval signature. N97 closes it on the "
                  "client: mmp-approve never signs server-supplied bytes as a challenge, so no sign-in produces it")
    # hardened mode, two users: both sign-ins can't be made into request + approve
    sub = {"batch_root": BATCH_ROOT, "count": 3}
    req = envelope("APPROVAL", approval_payload(role="request", user=uid(1), subject=sub))
    app = envelope("APPROVAL", dict(approval_payload(role="approve", user=uid(2), subject=sub),
                                    approval_id="0193a100-0000-7000-8000-000000000002"))
    login("hardened_signin_user1_valid", sent(A, ch=login_challenge(object_digest(req), HOST)), "", nonce=object_digest(req), rules="hardened")
    login("hardened_signin_user2_valid", sent(B, ch=login_challenge(object_digest(app), HOST)), "", nonce=object_digest(app), rules="hardened")
    req["sigs"] = [sent(A, ch=login_challenge(object_digest(req), HOST))]
    app["sigs"] = [sent(B, ch=login_challenge(object_digest(app), HOST))]
    env_case("hardened_two_signins_as_request_refused", req, "E_APPROVAL_INVALID", rules="hardened",
             note="user 1's sign-in, nonce = the request approval's digest")
    env_case("hardened_two_signins_as_approve_refused", app, "E_APPROVAL_INVALID", rules="hardened",
             note="user 2's sign-in, nonce = the approve approval's digest: neither counts, so no request + approval pair")
    return out

# ------------------------------------------------------------------ recorded approvals (approval PoC, real authenticators)

POC = pathlib.Path(__file__).resolve().parents[2] / "PoC-Approvals"
POC_BATCHES = ["Result-Linux1/batch-01a1e06e", "mmp-poc-state/batches/01a19dc5-b37a-74b5-b8a9-887fc467a053",
               "mmp-poc-state/batches/01a19dcb-2af0-7a4e-b390-3df417e93828"]
# Approver keys of the PoC's POLICY v8; device_bound is set here (the PoC predates the member): the YubiKeys, the
# Windows Hello key and the 1Password passkey as if registration had said device-bound, the unused ES256 key not.
POC_DEVICE_BOUND = {"wa:fd3fa0b7252e48c1a1d9656138a17614": True, "wa:d669fffcec5f317f0f7d5f4b7bcd478c": True,
                    "wa:786d616c9415ad5ff1de76c1e4109ee2": True, "wa:2e01fd117476a76f97c9181bab25c329": True,
                    "wa:c57e532da5c04f965a66242e40c54210": True, "wa:6258d1840275d0cb9fa0f6da7915ca37": False}
# Hand-written: approval file -> (what it is, code with browser+client allowed, code under the PoC's hardened rules,
# code with require_device_bound).
POC_APPROVALS = {
    "01a1e06f-c67a-71c5-93cf-306be7b02c49": ("YubiKey EdDSA, libfido2 on Linux, mmp-approve, request", "", "", ""),
    "01a1e071-02bd-77e9-8026-93445acd1c4d": ("YubiKey EdDSA, libfido2 on Linux, mmp-approve, approve", "", "", ""),
    "01a19dc9-5f89-709c-a0c9-cbfcb2a88497": ("YubiKey EdDSA, browser (extra client data member), approve", "", ORIGIN, ""),
    "01a19dcc-22f0-7db3-9cd8-88603dc2658b": ("YubiKey EdDSA, Windows WebAuthn API, mmp-approve, request", "", "", ""),
    "01a19dd3-6f6b-7003-8374-1a8ce740d938": ("1Password passkey ES256, browser, BE=1 BS=1 counter 0", "", ORIGIN, NOT_BOUND),
    "01a19dd5-e495-7d6f-80be-7e94a03a0978": ("1Password passkey ES256, browser, BE=1 BS=1 counter 0", "", ORIGIN, NOT_BOUND),
    "01a19dda-a39f-7c79-8f7d-aa69961e04e1": ("Windows Hello ES256, Windows WebAuthn API, mmp-approve", "", "", ""),
}

def poc_json(rel):
    f = POC / rel
    if not f.is_file(): sys.exit(f"missing {f}: the recorded cases need PoC-Approvals next to ContractVectors")
    return json.loads(f.read_bytes())

def poc_policy():
    p = strict_json(b64d(poc_json("mmp-poc-state/policy.json")["payload"]))
    approvers = [dict(a, device_bound=POC_DEVICE_BOUND[a["key_id"]]) for a in p["approvers"]]
    return p["approval_rules"], approvers

def recorded_cases(case):
    rules, approvers = poc_policy()
    origins, rp = rules["origins"], rules["rp_id"]
    RULE_SETS["recorded_simple"] = {"rp_id": rp, "origins": origins, "allowed": {k: ["browser", "client"] for k in KINDS}, "require_device_bound": False}
    RULE_SETS["recorded_hardened"] = {"rp_id": rp, "origins": origins, "allowed": {k: ["client"] for k in KINDS}, "require_device_bound": False}
    RULE_SETS["recorded_device_bound"] = dict(RULE_SETS["recorded_simple"], require_device_bound=True)
    seen = set()
    for b in POC_BATCHES:
        for f in sorted((POC / b / "approvals").glob("*.json")):
            what, simple, hardened, bound = POC_APPROVALS[f.stem]
            seen.add(f.stem)
            env = json.loads(f.read_bytes())
            short = f.stem[:13]
            case("recorded_%s_simple" % short, env, simple, rules="recorded_simple", aset="recorded", note="real assertion: " + what)
            case("recorded_%s_hardened" % short, env, hardened, rules="recorded_hardened", aset="recorded", note="real assertion: " + what)
            case("recorded_%s_device_bound" % short, env, bound, rules="recorded_device_bound", aset="recorded", note="real assertion: " + what)
    assert seen == set(POC_APPROVALS), seen
    # an older approval reaching the device after a newer one (counter 14 after 52): accepted with the warning
    env = poc_json("mmp-poc-state/batches/01a19dcb-2af0-7a4e-b390-3df417e93828/approvals/01a19dcc-22f0-7db3-9cd8-88603dc2658b.json")
    case("recorded_counter_out_of_order_warns", env, "", rules="recorded_simple", aset="recorded",
         counters={env["sigs"][0]["key_id"]: 52}, note="real YubiKey assertion with counter 14 after one with 52 (F2)")
    REGRESSION["recorded_counter_out_of_order_warns"] = True
    return approvers

# hand-written expectations for the multi-entry cases (checked in main)
MULTI = {
    "standing_two_approvers": (2, ["", ""]),
    "standing_entry_without_role": (1, ["E_APPROVAL_INVALID", ""]),
    "standing_same_key_twice_counts_once": (1, ["", ""]),
    "standing_hardened_browser_entry": (1, ["E_APPROVAL_ORIGIN", ""]),
    "standing_non_webauthn_entry_skipped": (1, [""]),
    "device_record_valid": (1, [""]),
    "device_record_role_missing": (0, ["E_APPROVAL_INVALID"]),
    "device_record_signed_for_other_object": (0, ["E_APPROVAL_INVALID"]),
    "job_type_webauthn_entry_ignored": (0, []),
}
REGRESSION = {"counter_increase": False, "counter_equal_warns": True, "counter_lower_warns": True,
              "counter_zero_after_nonzero_warns": True, "counter_zero_both": False, "counter_first_use": False}

# ------------------------------------------------------------------ Merkle vectors

def job(n):
    # job_ids whose string order differs from both the insertion order and the digest order
    jid = "0193b%03x-%04x-7000-8000-%012x" % ((n * 37) % 4096, (n * 7919) % 65536, n)
    return {"job_id": jid, "digest": digest_str(hashlib.sha256(b"mmp-test-merkle-job-%d" % n).digest())}

def merkle_cases():
    C = []
    def build(name, jobs, expect_error=None, note=""):
        try:
            order, root, proofs = m_build(jobs)
            got = {"ok": True, "order": order, "root": root, "proofs": proofs}
        except ValueError as e:
            got = {"ok": False, "error": str(e)}
        assert (got.get("error") == expect_error) if expect_error else got["ok"], (name, got)
        c = {"name": name, "op": "build", "input": {"jobs": jobs}, "expect": got}
        if note: c["note"] = note
        C.append(c); return got
    def verify(name, jd, bp, subject, reason, note=""):
        got = m_verify(jd, bp, subject)
        assert got == reason, (name, got, reason)
        c = {"name": name, "op": "verify", "input": {"job_digest": jd, "batch_proof": bp, "subject": subject},
             "expect": {"code": "E_APPROVAL_INVALID" if reason else "", "reason": reason}}
        if note: c["note"] = note
        C.append(c)

    trees = {}
    for n in range(1, 18):
        jobs = [job(100 * n + i) for i in range(n)][::-1]
        trees[n] = (jobs, build("build_%d_leaves" % n, jobs, note="input in reverse creation order; leaves sorted by job_id string"))
    # hand-checked structure: 3 leaves promote the last one, never duplicate it
    j3, t3 = trees[3]
    o = sorted(j3, key=lambda j: j["job_id"])
    lv = [m_leaf(bytes.fromhex(j["digest"][7:])) for j in o]
    assert t3["root"] == digest_str(m_node(m_node(lv[0], lv[1]), lv[2]))
    dup_root = digest_str(m_node(m_node(lv[0], lv[1]), m_node(lv[2], lv[2])))
    assert t3["proofs"][2] == [digest_str(m_node(lv[0], lv[1]))]
    j1, t1 = trees[1]
    assert t1["root"] == digest_str(m_leaf(bytes.fromhex(j1[0]["digest"][7:]))) and t1["proofs"] == [[]]
    # ordering is by job_id, not by digest or input order
    a, b, c_ = job(1), job(2), job(3)
    ids_sorted = sorted([a, b, c_], key=lambda j: j["job_id"]); dg_sorted = sorted([a, b, c_], key=lambda j: j["digest"])
    assert [j["job_id"] for j in ids_sorted] != [j["job_id"] for j in dg_sorted]
    build("order_by_job_id_not_digest", [c_, a, b], note="job_id order differs from digest order")
    build("empty_refused", [], "empty")
    build("duplicate_job_id_refused", [a, b, dict(b, digest=c_["digest"])], "duplicate_job_id")
    build("duplicate_digest_refused", [a, b, dict(c_, digest=a["digest"])], "duplicate_digest", note="N87")
    build("duplicate_job_refused", [a, b, b], "duplicate_job_id", note="no Bitcoin-style duplicated leaf")
    build("uppercase_job_id_refused", [a, dict(b, job_id=b["job_id"].upper())], "bad_job_id", note="D14 orders the lowercase string; anything else is refused")
    build("job_id_without_hyphens_refused", [a, dict(b, job_id=b["job_id"].replace("-", ""))], "bad_job_id")
    build("digest_uppercase_hex_refused", [a, dict(b, digest="sha256:" + b["digest"][7:].upper())], "bad_digest")
    build("digest_without_prefix_refused", [a, dict(b, digest=b["digest"][7:])], "bad_digest")

    def bp_of(n, i):
        jobs, t = trees[n]
        order = sorted(jobs, key=lambda j: j["job_id"])
        return order[i]["digest"], {"root": t["root"], "index": i, "count": n, "proof": list(t["proofs"][i])}, {"batch_root": t["root"], "count": n}
    for n, i in [(1, 0), (2, 0), (2, 1), (3, 2), (4, 3), (5, 4), (7, 6), (8, 5), (9, 8), (16, 7), (17, 16), (17, 0)]:
        jd, bp, s = bp_of(n, i)
        verify("valid_%d_of_%d" % (i, n), jd, bp, s, "")
    jd, bp, s = bp_of(5, 2)
    bp["proof"][1] = bp["proof"][0]; verify("wrong_sibling", jd, bp, s, "mismatch")
    jd, bp, s = bp_of(8, 2); bp["index"] = 3; verify("wrong_position_left_right", jd, bp, s, "mismatch", note="index 3 instead of 2: same path length, the job hashes on the other side")
    jd, bp, s = bp_of(8, 2); bp["index"] = 6; verify("wrong_position_other_subtree", jd, bp, s, "mismatch")
    jd, bp, s = bp_of(8, 2); bp["proof"] = bp["proof"][::-1]; verify("proof_reversed", jd, bp, s, "mismatch")
    jd, bp, s = bp_of(8, 2); bp["proof"] = bp["proof"][:-1]; verify("proof_truncated", jd, bp, s, "proof_length")
    jd, bp, s = bp_of(8, 2); bp["proof"] = bp["proof"] + [bp["root"]]; verify("proof_extra_element", jd, bp, s, "proof_length")
    jd, bp, s = bp_of(5, 4); bp["proof"] = []; verify("promoted_leaf_proof_empty", jd, bp, s, "proof_length", note="leaf 4 of 5 is promoted twice; it still needs one sibling")
    jd, bp, s = bp_of(1, 0); bp["proof"] = [bp["root"]]; verify("single_leaf_extra_element", jd, bp, s, "proof_length")
    jd, bp, s = bp_of(4, 1); verify("other_job_digest", trees[4][0][0]["digest"] if trees[4][0][0]["digest"] != jd else trees[4][0][1]["digest"], bp, s, "mismatch", note="a job that isn't at this position")
    jd, bp, s = bp_of(4, 1); verify("job_not_in_batch", job(9999)["digest"], bp, s, "mismatch")
    # F5: index 0 has the same path shape for counts 3 and 4
    jd, bp, s = bp_of(3, 0)
    assert m_expected_len(0, 3) == m_expected_len(0, 4) == 2
    verify("count_differs_from_subject", jd, dict(bp, count=4), s, "count_mismatch", note="F5: the path for index 0 fits counts 3 and 4; the signed count decides")
    verify("count_matches_but_tree_smaller", jd, dict(bp, count=4), dict(s, count=4), "", note="F5: the Merkle path alone can't tell 3 from 4; the approval's signed count binds it")
    verify("root_differs_from_subject", jd, bp, dict(s, batch_root=trees[4][1]["root"]), "root_mismatch")
    verify("bitcoin_duplicate_root_refused", jd, dict(bp, root=dup_root), dict(s, batch_root=dup_root), "mismatch",
           note="the root of a tree with the odd leaf duplicated is not this batch's root")
    jd4, bp4, s4 = bp_of(4, 0)
    jobs4 = sorted(trees[4][0], key=lambda j: j["job_id"])
    l4 = [m_leaf(bytes.fromhex(j["digest"][7:])) for j in jobs4]
    inner = digest_str(m_node(l4[0], l4[1]))
    verify("interior_node_as_job_refused", inner, {"root": bp4["root"], "index": 0, "count": 2, "proof": [digest_str(m_node(l4[2], l4[3]))]},
           {"batch_root": bp4["root"], "count": 2}, "mismatch", note="second preimage: an inner node presented as a job digest; leaves and nodes are domain-separated")
    verify("index_equals_count", jd4, dict(bp4, index=4), s4, "index_range")
    verify("index_negative", jd4, dict(bp4, index=-1), s4, "index_range")
    verify("count_zero", jd4, dict(bp4, count=0), dict(s4, count=0), "count_range")
    verify("count_over_limit", jd4, dict(bp4, count=10001), dict(s4, count=10001), "count_range", note="Common 13: at most 10,000 jobs")
    jd, bp, s = bp_of(16, 7)
    verify("count_10000_short_proof", jd, dict(bp, count=10000), dict(s, count=10000), "proof_length", note="10,000 leaves need 14 siblings at index 7")
    verify("proof_element_uppercase_refused", jd4, dict(bp4, proof=[bp4["proof"][0].upper().replace("SHA256", "sha256")] + bp4["proof"][1:]), s4, "format")
    verify("root_without_prefix_refused", jd4, dict(bp4, root=bp4["root"][7:]), dict(s4, batch_root=bp4["root"][7:]), "format")
    verify("job_digest_malformed_refused", jd4[:-1], bp4, s4, "format")

    # recorded batches from the approval PoC: the root rebuilt here must be the root the approvers signed
    for bdir in POC_BATCHES:
        req = poc_json(bdir + "/request.json")
        jobs = [{"job_id": strict_json(b64d(e["payload"]))["job_id"], "digest": digest_str(object_digest(e))} for e in req["jobs"]]
        subjects = {(p["subject"]["batch_root"], p["subject"]["count"])
                    for f in sorted((POC / bdir / "approvals").glob("*.json"))
                    for p in [strict_json(b64d(json.loads(f.read_bytes())["payload"]))]}
        assert len(subjects) == 1, subjects
        (root, count), = subjects
        got = build("recorded_batch_%s" % req["batch_id"][:8], jobs, note="real PoC batch: the root equals the batch_root its approvals signed")
        assert got["root"] == root and len(got["order"]) == count, (bdir, got["root"], root)
        for i, jid in enumerate(got["order"]):
            pr = req["proofs"][jid]
            assert pr == {"root": root, "index": i, "count": count, "proof": got["proofs"][i]}, (bdir, jid)
            jd = next(j["digest"] for j in jobs if j["job_id"] == jid)
            verify("recorded_batch_%s_job_%d" % (req["batch_id"][:8], i), jd, pr, {"batch_root": root, "count": count}, "",
                   note="the proof as the PoC delivered it next to the job")
    return C

# ------------------------------------------------------------------ main

def main(d):
    d = pathlib.Path(d)
    wc, approver_sets = webauthn_cases()
    for c in wc:
        e = c["expect"]
        if c["name"] in MULTI:
            nvalid, codes = MULTI[c["name"]]
            assert len(e["valid_keys"]) == nvalid and [x["code"] for x in e["entries"]] == codes, (c["name"], e)
        if c["name"] in REGRESSION:
            assert e["entries"][0]["counter_regression"] is REGRESSION[c["name"]], c["name"]
    (d / "webauthn.json").write_text(json.dumps({
        "set": "webauthn", "spec": "LLD Common v0.20 3, 4.2, 4.4, 5.9, 6.1-6.6, 12; change list v2.20 N79-N88, v2.22 N97",
        "approver_sets": approver_sets, "rule_sets": RULE_SETS, "cases": wc}, indent=1) + "\n")
    mc = merkle_cases()
    (d / "merkle.json").write_text(json.dumps({
        "set": "merkle", "spec": "LLD Common v0.20 6.5, 10.1, 13 (D14, F1, F5); change list v2.20 N87",
        "max_leaves": MAX_LEAVES, "max_proof": MAX_PROOF, "cases": mc}, indent=1) + "\n")
    print(f"webauthn: {len(wc)} cases, merkle: {len(mc)} cases")

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "../testvectors")
