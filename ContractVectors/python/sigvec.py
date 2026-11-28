#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Repository: https://github.com/OldNGrumpy/ManageMyPrem

"""Generate canon.json and envelope.json test vectors (LLD Common 3, 4, 13).

Independent of the Go code: own strict JSON check, JCS, signing input and verification order, using only the
standard library and `cryptography`. Every case carries the expected outcome written by hand; the generator
asserts that its own reference verifier agrees before writing the file.

Usage: sigvec.py <testvectors-dir>      (never pipe the output into head)
"""
import base64, hashlib, json, sys, pathlib
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

MAX_SAFE = 2**53 - 1
MAX_DEPTH = 16

# ------------------------------------------------------------------ strict parse + JCS

class Refused(Exception):
    def __init__(self, cls): super().__init__(cls); self.cls = cls

def _float(_): raise Refused("number")
def _const(_): raise Refused("syntax")          # NaN, Infinity
def _int(s):
    if s == "-0": raise Refused("number")
    n = int(s)
    if abs(n) > MAX_SAFE: raise Refused("number")
    return n
def _pairs(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)): raise Refused("duplicate")
    return dict(pairs)

def _check(v, depth):
    if isinstance(v, str):
        if any(0xD800 <= ord(c) <= 0xDFFF for c in v): raise Refused("utf8")
    elif isinstance(v, (list, dict)):
        if depth >= MAX_DEPTH: raise Refused("depth")
        for k, x in (v.items() if isinstance(v, dict) else enumerate(v)):
            if isinstance(k, str): _check(k, depth + 1)
            _check(x, depth + 1)

def strict(b):
    """Parse bytes as strict I-JSON for MMP. Raises Refused(class)."""
    try: s = b.decode("utf-8")
    except UnicodeDecodeError: raise Refused("utf8")
    try:
        v = json.loads(s, object_pairs_hook=_pairs, parse_float=_float, parse_int=_int, parse_constant=_const)
    except Refused: raise
    except ValueError: raise Refused("syntax")
    _check(v, 0)
    return v

def jcs(v):
    if v is None: return "null"
    if v is True: return "true"
    if v is False: return "false"
    if isinstance(v, int): return str(v)
    if isinstance(v, str):
        out = ['"']
        for ch in v:
            o = ord(ch)
            if ch == '"': out.append('\\"')
            elif ch == '\\': out.append('\\\\')
            elif ch == '\b': out.append('\\b')
            elif ch == '\f': out.append('\\f')
            elif ch == '\n': out.append('\\n')
            elif ch == '\r': out.append('\\r')
            elif ch == '\t': out.append('\\t')
            elif o < 0x20: out.append('\\u%04x' % o)
            else: out.append(ch)
        out.append('"'); return "".join(out)
    if isinstance(v, list): return "[" + ",".join(jcs(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ",".join(jcs(k) + ":" + jcs(v[k]) for k in sorted(v, key=lambda k: k.encode("utf-16-be"))) + "}"
    raise TypeError(type(v))

def canon_bytes(v): return jcs(v).encode()

def b64e(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def b64d_strict(s):
    """base64url, no padding, no other characters, zero trailing bits."""
    if not isinstance(s, str) or any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for c in s):
        raise ValueError("alphabet")
    if len(s) % 4 == 1: raise ValueError("length")
    b = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if b64e(b) != s: raise ValueError("trailing bits")
    return b

# ------------------------------------------------------------------ canon vectors

def canon_cases():
    C = []
    def ok(name, src, note=""):
        C.append((name, src.encode() if isinstance(src, str) else src, {"canonical_b64": None}, note))
    def bad(name, src, cls, note=""):
        C.append((name, src.encode() if isinstance(src, str) else src, {"error": cls}, note))
    ok("whitespace_and_order", ' { "b" : 2 ,\n "a" : [ 1 , true , null ] } ')
    ok("utf16_key_order", '{"\\ufb33":1,"\\ud83d\\ude00":2,"a":3,"\\u0080":4}', "U+1F600 sorts before U+FB33 by UTF-16 units; by code point it would not")
    ok("escapes_resolved", '{"s":"\\u00e9\\/\\u2028\\u001f\\b\\f\\n\\r\\t\\"\\\\"}', "é and U+2028 raw, / unescaped, U+001F as \\u001f")
    ok("raw_utf8_kept", '{"s":"ö😀"}')
    ok("max_safe_integers", '[9007199254740991,-9007199254740991,0,-1]')
    ok("depth_16", "[" * 16 + "]" * 16, "16 nested containers are allowed")
    ok("empty_containers", '{"a":{},"b":[],"c":""}')
    bad("depth_17", "[" * 17 + "]" * 17, "depth")
    bad("depth_17_objects", '{"a":' * 17 + "1" + "}" * 17, "depth")
    bad("duplicate", '{"a":1,"a":2}', "duplicate")
    bad("duplicate_after_unescape", '{"a":1,"\\u0061":2}', "duplicate")
    bad("duplicate_nested", '{"x":{"k":1,"k":1}}', "duplicate")
    bad("float", '{"a":1.0}', "number")
    bad("exponent", '{"a":1E2}', "number")
    bad("exponent_lower", '[1e0]', "number")
    bad("minus_zero", '[-0]', "number")
    bad("too_big", '[9007199254740992]', "number")
    bad("too_small", '[-9007199254740992]', "number")
    bad("leading_zero", '[01]', "syntax")
    bad("plus_sign", '[+1]', "syntax")
    bad("nan", '[NaN]', "syntax")
    bad("trailing_comma", '[1,]', "syntax")
    bad("trailing_data", '{} {}', "syntax")
    bad("single_quotes", "{'a':1}", "syntax")
    bad("raw_control_char", '["a\tb"]', "syntax")
    bad("lone_high_surrogate", '["\\ud800"]', "utf8")
    bad("lone_low_surrogate", '["\\udc00x"]', "utf8")
    bad("lone_surrogate_in_key", '{"\\ud83d":1}', "utf8")
    bad("invalid_utf8", b'["\xff"]', "utf8")
    bad("overlong_utf8", b'["\xc0\xaf"]', "utf8")
    bad("utf8_encoded_surrogate", b'["\xed\xa0\x80"]', "utf8")
    bad("empty_input", "", "syntax")
    out = []
    for name, src, exp, note in C:
        try:
            got = {"canonical_b64": b64e(canon_bytes(strict(src)))}
        except Refused as r:
            got = {"error": r.cls}
        if "canonical_b64" in exp:
            assert "canonical_b64" in got, (name, got)
            exp = got
        assert got == exp, (name, got, exp)
        c = {"name": name, "input": {"json_b64": b64e(src)}, "expect": exp}
        if note: c["note"] = note
        out.append(c)
    return out

# ------------------------------------------------------------------ envelope reference verifier (Common 4.5, steps 1-6)

LIMITS = {"TASK": 320 << 10, "CATALOG": 12 << 20, "RESULT": 2560 << 10, "INVENTORY": 8 << 20, "LOGBATCH": 4 << 20, "REVOCATION": 1 << 20}
GENERAL = 64 << 10
TYPES = {"POLICY", "BASELINE", "DEVICE_RECORD", "TASK", "CONFIG_ITEM", "CATALOG", "REVOCATION", "JOB", "APPROVAL",
         "STANDING_APPROVAL", "SETTINGS", "CANCEL", "RESULT", "INVENTORY", "LOGBATCH", "STATUS"}
OUTER = {"type", "ver", "installation_id", "payload", "sigs"}
SIG_MEMBERS = {"alg", "key_id", "sig", "authenticator_data", "client_data_json", "signature", "user_handle"}
CANCEL_MEMBERS = {"device_id", "job_ids", "issued_at"}

def object_bytes(typ, ver, inst, payload):
    """Common 4.2: the object digest's input (every ver) and what ver-1 key signatures cover."""
    return f"MMP/{typ}/v{ver}".encode() + b"\0" + inst.encode() + b"\0" + payload

def sig_input_v2(typ, ver, inst, payload, label=b"mmp-sig/v1", h=hashlib.sha512):
    """N362: the ver-2 signing input, written from the text: label NUL, u8-length type, u64be ver,
    u8-length installation_id, SHA-512(payload)."""
    t, i = typ.encode(), inst.encode()
    assert len(t) < 256 and len(i) < 256
    return label + b"\0" + bytes([len(t)]) + t + ver.to_bytes(8, "big") + bytes([len(i)]) + i + h(payload).digest()

def signing_input(typ, ver, inst, payload):
    return object_bytes(typ, ver, inst, payload) if ver <= 1 else sig_input_v2(typ, ver, inst, payload)

def ref_verify(raw, pinned, keys, threshold):
    """Returns (code, digest_or_None, valid_key_ids)."""
    if len(raw) > max(LIMITS.values()): return "E_TOO_LARGE", None, []
    try: env = strict(raw)
    except Refused: return "E_ENVELOPE", None, []
    if not isinstance(env, dict) or set(env) != OUTER: return "E_ENVELOPE", None, []
    t, v, inst, p, sigs = env["type"], env["ver"], env["installation_id"], env["payload"], env["sigs"]
    if not (isinstance(t, str) and type(v) is int and isinstance(inst, str) and isinstance(p, str) and isinstance(sigs, list)):
        return "E_ENVELOPE", None, []
    for s in sigs:
        if not isinstance(s, dict) or not set(s) <= SIG_MEMBERS or not all(isinstance(x, str) for x in s.values()):
            return "E_ENVELOPE", None, []
    if len(raw) > LIMITS.get(t, GENERAL): return "E_TOO_LARGE", None, []
    if t not in TYPES or v not in (1, 2): return "E_ENVELOPE", None, []
    if inst != pinned: return "E_INSTALLATION", None, []
    if len(sigs) > 8: return "E_ENVELOPE", None, []
    try: pb = b64d_strict(p)
    except ValueError: return "E_ENVELOPE", None, []
    si = signing_input(t, v, inst, pb)
    digest = "sha256:" + hashlib.sha256(object_bytes(t, v, inst, pb)).hexdigest()
    valid = set()
    for s in sigs:
        k = keys.get(s.get("key_id"))
        if k is None or s["key_id"] in valid or s.get("alg") != k["alg"]: continue
        try: sig = b64d_strict(s.get("sig", ""))
        except ValueError: continue
        try:
            if k["alg"] == "ed25519":
                k["pub"].verify(sig, si)
            elif k["alg"] == "es256":
                if len(sig) != 64: continue
                from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
                k["pub"].verify(encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")), si, ec.ECDSA(hashes.SHA256()))
            else: continue
        except Exception: continue
        valid.add(s["key_id"])
    valid = sorted(valid)
    if threshold < 1 or len(valid) < threshold: return "E_SIG_THRESHOLD", digest, valid
    try: obj = strict(pb)
    except Refused: return "E_NONCANONICAL", digest, valid
    if canon_bytes(obj) != pb: return "E_NONCANONICAL", digest, valid
    if t == "CANCEL" and (not isinstance(obj, dict) or not set(obj) <= CANCEL_MEMBERS): return "E_SCHEMA", digest, valid
    return "", digest, valid

# ------------------------------------------------------------------ keys (fixed, test-only)

def ed_key(n):
    priv = ed25519.Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"mmp-test-ed25519-%d" % n).digest())
    raw = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return {"priv": priv, "pub": priv.public_key(), "alg": "ed25519", "raw": raw,
            "id": "ed25519:" + hashlib.sha256(raw).hexdigest()[:32]}

def p256_key(n):
    d = int.from_bytes(hashlib.sha256(b"mmp-test-p256-%d" % n).digest(), "big") % (2**256 - 2**224 + 2**192 + 2**96 - 1) or 1
    priv = ec.derive_private_key(d, ec.SECP256R1())
    raw = priv.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    return {"priv": priv, "pub": priv.public_key(), "alg": "es256", "raw": raw,
            "id": "p256:" + hashlib.sha256(raw).hexdigest()[:32]}

def sign(k, si, der=False):
    if k["alg"] == "ed25519": return k["priv"].sign(si)
    s = k["priv"].sign(si, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    if der: return s
    r, ss = decode_dss_signature(s)
    return r.to_bytes(32, "big") + ss.to_bytes(32, "big")

# ------------------------------------------------------------------ envelope vectors

INST = "0192a3b4-c5d6-7e8f-9a0b-1c2d3e4f5a6b"
OTHER_INST = "0192a3b4-c5d6-7e8f-9a0b-ffffffffffff"
CANCEL = {"device_id": "0192a3b4-0000-7000-8000-000000000001", "job_ids": ["0192a3b4-0000-7000-8000-0000000000aa"], "issued_at": 1763290000}

def envelope_cases():
    A, B, U = ed_key(1), ed_key(2), ed_key(99)   # U is not trusted
    P = p256_key(1)
    trusted = [A, B, P]
    keymap = {k["id"]: k for k in trusted}

    def mk(payload_bytes=None, typ="CANCEL", ver=1, inst=INST, signers=(A,), sign_type=None, sign_inst=None,
           sign_payload=None, der=False, alg_override=None, payload_str=None, extra_sigs=()):
        pb = canon_bytes(CANCEL) if payload_bytes is None else payload_bytes
        si = signing_input(sign_type or typ, ver if type(ver) is int else 1, sign_inst or inst, sign_payload or pb)
        sigs = [{"alg": alg_override or k["alg"], "key_id": k["id"], "sig": b64e(sign(k, si, der))} for k in signers]
        sigs += list(extra_sigs)
        return {"type": typ, "ver": ver, "installation_id": inst, "payload": payload_str or b64e(pb), "sigs": sigs}

    def ser(env): return jcs(env).encode()
    C = []
    def case(name, raw, code, threshold=1, note=""):
        C.append((name, raw, code, threshold, note))

    case("ed25519_valid", ser(mk()), "")
    case("es256_valid", ser(mk(signers=(P,))), "")
    case("two_keys_threshold_2", ser(mk(signers=(A, P))), "", 2)
    case("es256_der_refused", ser(mk(signers=(P,), der=True)), "E_SIG_THRESHOLD", note="ES256 must be the 64-byte r||s form; DER is not counted")
    case("cross_type_replay", ser(mk(typ="JOB", sign_type="CANCEL")), "E_SIG_THRESHOLD", note="type is in the signing input")
    case("other_installation_signature", ser(mk(sign_inst=OTHER_INST)), "E_SIG_THRESHOLD", note="installation_id is in the signing input")
    case("wrong_installation", ser(mk(inst=OTHER_INST)), "E_INSTALLATION")
    case("tampered_payload", ser(mk(sign_payload=canon_bytes(dict(CANCEL, issued_at=1)))), "E_SIG_THRESHOLD")
    case("unknown_key_ignored", ser(mk(signers=(U, A))), "")
    case("only_unknown_key", ser(mk(signers=(U,))), "E_SIG_THRESHOLD")
    case("same_key_twice_counts_once", ser(mk(signers=(A, A))), "E_SIG_THRESHOLD", 2)
    case("alg_mismatch_ignored", ser(mk(signers=(A,), alg_override="es256")), "E_SIG_THRESHOLD", note="alg is bound to the registered key")
    case("webauthn_entry_ignored_here", ser(mk(extra_sigs=[{"alg": "webauthn", "key_id": "wa:00000000000000000000000000000000",
         "authenticator_data": "AA", "client_data_json": "AA", "signature": "AA"}])), "", note="WebAuthn entries are verified elsewhere; here they don't count and don't refuse")
    case("nine_sig_entries", ser(mk(signers=(A,) * 9)), "E_ENVELOPE")
    case("eight_sig_entries", ser(mk(signers=(U,) * 7 + (A,))), "")
    pb = canon_bytes(CANCEL)
    # a payload whose length isn't a multiple of 3, so its encoding has padding and unused trailing bits
    for n in (1763290000, 17632900000, 176329000000):
        ob = canon_bytes(dict(CANCEL, issued_at=n))
        if len(ob) % 3: break
    case("padded_payload", ser(mk(payload_bytes=ob, payload_str=base64.urlsafe_b64encode(ob).decode())), "E_ENVELOPE")
    good = b64e(ob)
    alt = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    last = alt.index(good[-1])
    assert last & 1 == 0
    case("payload_trailing_bits", ser(mk(payload_bytes=ob, payload_str=good[:-1] + alt[last | 1])), "E_ENVELOPE",
         note="decodes to the same bytes in lenient decoders; must be refused")
    # find a payload whose encoding has '-' or '_', then use the standard alphabet
    for i in range(1000):
        cp = dict(CANCEL, device_id="dev-" + "~?" * (i % 7) + str(i)); cpb = canon_bytes(cp); e = b64e(cpb)
        if "-" in e or "_" in e: break
    assert "-" in e or "_" in e
    case("payload_standard_alphabet", ser(mk(payload_bytes=cpb, payload_str=e.replace("-", "+").replace("_", "/"))), "E_ENVELOPE")
    case("sig_padded_ignored", ser(dict(mk(), sigs=[dict(mk()["sigs"][0], sig=mk()["sigs"][0]["sig"] + "==")])), "E_SIG_THRESHOLD")
    case("unknown_type", ser(mk(typ="FOO")), "E_ENVELOPE")
    case("ver_3", ser(mk(ver=3)), "E_ENVELOPE", note="ver 2 is the digest form (N362, set sig_form); 3 is unknown")
    case("ver_0", ser(mk(ver=0)), "E_ENVELOPE")
    case("ver_string", ser(mk(ver="1")), "E_ENVELOPE")
    case("outer_unknown_member", ser(dict(mk(), extra=1)), "E_ENVELOPE")
    case("outer_case_variant", ser({("Type" if k == "type" else k): v for k, v in mk().items()}), "E_ENVELOPE", note="member names are case-sensitive")
    case("outer_missing_sigs", ser({k: v for k, v in mk().items() if k != "sigs"}), "E_ENVELOPE")
    raw = ser(mk()); case("outer_duplicate_member", raw[:-1] + b',"type":"CANCEL"}', "E_ENVELOPE")
    case("outer_pretty_printed", json.dumps(mk(), indent=2).encode(), "", note="only the payload must be canonical")
    case("outer_float_ver", ser(mk()).replace(b'"ver":1', b'"ver":1.0'), "E_ENVELOPE")
    case("sig_unknown_member", ser(dict(mk(), sigs=[dict(mk()["sigs"][0], extra="x")])), "E_ENVELOPE")
    case("noncanonical_payload_whitespace", ser(mk(payload_bytes=b'{ "device_id":"' + CANCEL["device_id"].encode() + b'","issued_at":1763290000,"job_ids":["' + CANCEL["job_ids"][0].encode() + b'"]}')), "E_NONCANONICAL")
    case("noncanonical_payload_order", ser(mk(payload_bytes=json.dumps(CANCEL, separators=(",", ":")).encode())), "E_NONCANONICAL", note="members not in JCS order")
    case("payload_duplicate_member", ser(mk(payload_bytes=pb[:-1] + b',"issued_at":1}')), "E_NONCANONICAL", note="library decision L1: strict-parse failure of a signed payload is E_NONCANONICAL")
    case("payload_float", ser(mk(payload_bytes=canon_bytes(dict(CANCEL, issued_at=0)).replace(b'"issued_at":0', b'"issued_at":0.5'))), "E_NONCANONICAL")
    case("payload_unknown_member", ser(mk(payload_bytes=canon_bytes(dict(CANCEL, reason="x")))), "E_SCHEMA")
    case("payload_case_variant_member", ser(mk(payload_bytes=canon_bytes(dict(CANCEL, Device_id="x")))), "E_SCHEMA", note="a case variant is an unknown member, not an alias")
    big = dict(CANCEL, job_ids=["0192a3b4-0000-7000-8000-%012x" % i for i in range(1700)])
    case("cancel_over_64k", ser(mk(payload_bytes=canon_bytes(big))), "E_TOO_LARGE")
    case("threshold_zero_refused", ser(mk()), "E_SIG_THRESHOLD", 0, note="a threshold below 1 never verifies")

    out = []
    for name, raw, code, thr, note in C:
        if raw is None: continue
        got, digest, valid = ref_verify(raw, INST, keymap, thr)
        assert got == code, (name, got, code)
        exp = {"code": code}
        if digest: exp["digest"], exp["valid_keys"] = digest, valid
        c = {"name": name, "input": {"envelope_b64": b64e(raw), "threshold": thr}, "expect": exp}
        if note: c["note"] = note
        out.append(c)
    keys = [{"key_id": k["id"], "alg": k["alg"], "public_b64": b64e(k["raw"])} for k in trusted]
    return out, keys

def sig_form_cases():
    """N362: ver 2 signs the fixed-size digest form; ver 1 the object bytes. Neither form's signature counts for the
    other; kind, ver, installation and payload stay bound; the object digest is SHA-256 of the object bytes."""
    A, P = ed_key(1), p256_key(1)
    keymap = {k["id"]: k for k in (A, P)}
    pb = canon_bytes(CANCEL)
    other = canon_bytes(dict(CANCEL, issued_at=1763290001))

    def env(ver, si, signers=(A,), payload=pb, typ="CANCEL"):
        return {"type": typ, "ver": ver, "installation_id": INST, "payload": b64e(payload),
                "sigs": [{"alg": k["alg"], "key_id": k["id"], "sig": b64e(sign(k, si))} for k in signers]}

    def ser(e): return jcs(e).encode()
    v2 = sig_input_v2("CANCEL", 2, INST, pb)
    C = []
    def case(name, raw, code, threshold=1, note="", si=None):
        C.append((name, raw, code, threshold, note, si))

    case("v2_ed25519_valid", ser(env(2, v2)), "", si=v2, note="the digest form, 11+1+6+8+1+36+64 = 127 bytes for CANCEL")
    case("v2_es256_valid", ser(env(2, v2, signers=(P,))), "", si=v2, note="ES256 over SHA-256 of the digest form")
    case("v2_two_keys", ser(env(2, v2, signers=(A, P))), "", 2, si=v2)
    case("v1_still_valid", ser(env(1, object_bytes("CANCEL", 1, INST, pb))), "", si=object_bytes("CANCEL", 1, INST, pb),
         note="old form accepted until the cleanup item")
    case("v1_form_signature_in_v2_envelope", ser(env(2, object_bytes("CANCEL", 2, INST, pb))), "E_SIG_THRESHOLD",
         note="a signature over the whole object doesn't count in a ver-2 envelope")
    case("v1_signature_copied_into_v2_envelope", ser(env(2, object_bytes("CANCEL", 1, INST, pb))), "E_SIG_THRESHOLD")
    case("v2_form_signature_in_v1_envelope", ser(env(1, v2)), "E_SIG_THRESHOLD", note="nor the other way round")
    case("v2_form_with_ver_1_in_v1_envelope", ser(env(1, sig_input_v2("CANCEL", 1, INST, pb))), "E_SIG_THRESHOLD")
    case("v2_kind_confusion", ser(env(2, sig_input_v2("JOB", 2, INST, pb))), "E_SIG_THRESHOLD", note="the type is bound")
    case("v2_kind_confusion_envelope", ser(env(2, v2, typ="JOB")), "E_SIG_THRESHOLD", note="a CANCEL signature presented as a JOB")
    case("v2_installation_confusion", ser(env(2, sig_input_v2("CANCEL", 2, OTHER_INST, pb))), "E_SIG_THRESHOLD")
    case("v2_ver_confusion", ser(env(2, sig_input_v2("CANCEL", 3, INST, pb))), "E_SIG_THRESHOLD", note="ver is bound")
    case("v2_payload_substitution", ser(env(2, sig_input_v2("CANCEL", 2, INST, other))), "E_SIG_THRESHOLD",
         note="SHA-512 of another payload")
    case("v2_payload_swapped_after_signing", ser(env(2, v2, payload=other)), "E_SIG_THRESHOLD")
    case("v2_wrong_label", ser(env(2, sig_input_v2("CANCEL", 2, INST, pb, label=b"mmp-sig/v2"))), "E_SIG_THRESHOLD")
    case("v2_sha256_instead_of_sha512", ser(env(2, sig_input_v2("CANCEL", 2, INST, pb, h=hashlib.sha256))), "E_SIG_THRESHOLD")
    case("v2_whole_object_hash_instead_of_payload", ser(env(2, sig_input_v2("CANCEL", 2, INST, object_bytes("CANCEL", 2, INST, pb)))),
         "E_SIG_THRESHOLD", note="the hash is over the payload only; type, ver and installation are fields")
    mixed = env(2, v2)
    mixed["sigs"].append({"alg": "es256", "key_id": P["id"], "sig": b64e(sign(P, object_bytes("CANCEL", 2, INST, pb)))})
    case("v2_mixed_forms_threshold_2", ser(mixed), "E_SIG_THRESHOLD", 2, note="only the digest-form signature counts")
    case("v2_mixed_forms_threshold_1", ser(mixed), "", 1, si=v2)

    out = []
    for name, raw, code, thr, note, si in C:
        got, digest, valid = ref_verify(raw, INST, keymap, thr)
        assert got == code, (name, got, code)
        exp = {"code": code}
        if digest: exp["digest"], exp["valid_keys"] = digest, valid
        if si is not None: exp["signing_input_hex"] = si.hex()
        c = {"name": name, "input": {"envelope_b64": b64e(raw), "threshold": thr}, "expect": exp}
        if note: c["note"] = note
        out.append(c)
    keys = [{"key_id": k["id"], "alg": k["alg"], "public_b64": b64e(k["raw"])} for k in (A, P)]
    return out, keys

def main(d):
    d = pathlib.Path(d)
    cc = canon_cases()
    (d / "canon.json").write_text(json.dumps({"set": "canon", "spec": "LLD Common v0.9 3 (strict JSON, JCS)",
        "classes": ["syntax", "duplicate", "number", "depth", "utf8"], "cases": cc}, indent=1, ensure_ascii=False) + "\n")
    ec_, keys = envelope_cases()
    (d / "envelope.json").write_text(json.dumps({"set": "envelope", "spec": "LLD Common v0.9 4.2-4.5, 13",
        "installation_id": INST, "keys": keys, "payload_type": "CANCEL {device_id, job_ids, issued_at}",
        "cases": ec_}, indent=1) + "\n")
    sf, sfkeys = sig_form_cases()
    (d / "sig_form.json").write_text(json.dumps({"set": "sig_form", "spec": "LLD Common 4.2 as changed by N362 (slice 12): "
        "ver 1 signs the object bytes, ver 2 the digest form; object digest = SHA-256(object bytes)",
        "installation_id": INST, "keys": sfkeys, "payload_type": "CANCEL {device_id, job_ids, issued_at}", "cases": sf}, indent=1) + "\n")
    print(f"canon: {len(cc)} cases, envelope: {len(ec_)} cases")

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "../testvectors")
