# mmp-common — shared contract library (Go module `mmp/common`)

**Date:** 2026-11-16 (decision digest E4, project review P7). The code that client (agent, executor) and server
import for everything both sides must agree on. Written from [[LLD-Common-v0.9]] and [[LLD-Server-v0.6]] plus the decided
items in [[Change list for the next versions]] (C2, V1, V2, V5, V6) and [[Change list for v2.10]] (N7, N8). Go 1.24, standard library only.

| Package | What | Spec |
|---|---|---|
| `canon` | Own strict JSON parser (I-JSON: integers within ±(2^53−1) only, no duplicates, no lone surrogates, depth 16 counting containers), JCS output (RFC 8785, UTF-16 key order), `Decode` into structs with **case-sensitive** member check (unknown or case variant → `ErrUnknown`) | Common 3 |
| `envelope` | Signing input, object digest, `Open` (steps 1–3: size, outer members, type, ver, installation, base64url strict), `ValidKeys` (step 4: distinct trusted keys, alg bound to key, ES256 64-byte r‖s only), `Decode` (step 6: canonical payload, struct members), `DecodeChecked` (step 6 with the type's payload schema from `schema`; returns code and failing path), `Verify`, `New`/`SignEd25519`/`SignES256`; **`VerifyWebAuthn` (19 Nov)**: step 4 for approver signatures through `webauthn` (APPROVAL: exactly one entry, by the approver in `user_id`; STANDING_APPROVAL, DEVICE_RECORD: per-entry outcome and distinct valid keys for the caller's threshold; other types: ignored) | Common 4.2–4.5, 5.9, 13 |
| `schema` | **Per-type payload schemas (18 Nov):** every type of Common 4.3 (POLICY, BASELINE, DEVICE_RECORD, TASK, CONFIG_ITEM with the Client 9 bodies, CATALOG header, REVOCATION, JOB, APPROVAL, STANDING_APPROVAL, SETTINGS, CANCEL, RESULT, INVENTORY, LOGBATCH, STATUS, HEALTH) plus the built-in structured results `health.collect`, `service.status`, `system.reboot`, `winget.upgrade` and (19 Nov, from the Windows Update PoC) `wua.scan`, `wua.install` (5.14; v2.26 N113–N126, Proposed): required, optional and conditional members, types, integer ranges, patterns, lengths, enums, array limits, cross-member rules. `Validate(typ, payload []byte) (refusal.Code, path string, error)`, `ValidateValue(typ, canon.Value)`, `Structured(action, canon.Value)`, `BuiltinResult(action, result)` (checks on the whole RESULT after `Structured`: R224 `reboot_required` copy, `wua.*` `reason` only in a `failed` RESULT; v2.27 N129), `Types()`, `StructuredActions()`, `LogLevel(source, n)` (N71: journald priority or Windows event level → LOGBATCH level); failure is `E_SCHEMA` with the JSON pointer of the first failing member in a fixed order (members in JCS order, then cross-member rules) | Common 4.3, 5.1–5.14, Client 8.11, 9; v2.18 N48–N70 |
| `webauthn` | **(19 Nov)** `VerifyAssertion(Entry, []Approver, Rules, Request) (Result, refusal.Code, error)`: challenge = object digest, signed bytes authenticatorData ‖ SHA-256(clientDataJSON); client data strict with unknown members ignored and exact names (`type`, `challenge`, `origin` per kind, `crossOrigin` absent or false); 37-byte header only (AT, ED vs length, rpIdHash, UP, UV, BS without BE, `require_device_bound`: key registered device-bound and BE = BS = 0); ES256 (P-256 key, strict DER), EdDSA (Ed25519), RS256 (≥ 2048 bits) bound to the approver's registered COSE alg; key ID = `wa:` of the credential ID; counter regression is `Result.CounterRegression`, never a refusal. `Purpose(type, payload)` gives kind and role; `Rules.AllowedOrigins(kind)`. **Sign-in (N97):** `LoginChallenge(nonce, host) ([32]byte, error)` = SHA-256(`MMP-LOGIN-v1` ‖ 0x00 ‖ nonce ‖ lowercase host; nonce 32 bytes, host printable ASCII), built by `mmp-approve` and recomputed by the server; `VerifyLogin(Entry, []Approver, Rules, nonce, host, storedCounter)` checks a sign-in with the same client/authenticator data rules, any origin in `Rules.Origins`, no role or device-bound rule | Common 3, 6.1–6.6, 12; v2.20 N79–N86, N88; v2.22 N97 |
| `merkle` | **(19 Nov)** `Build([]Job) (*Batch, error)` (leaves ordered by the job_id string, D14; `0x00` leaf / `0x01` node, odd node promoted; refuses empty, > 10,000, malformed IDs or digests, duplicate job IDs or digests), `Batch.ProofFor(i)`, `Verify(jobDigest, Proof, Subject) (refusal.Code, reason)` (root and count must equal the signed subject, F5; exact path length; `E_APPROVAL_INVALID` with reason `format`, `root_mismatch`, `count_mismatch`, `count_range`, `index_range`, `proof_length`, `mismatch`), `ProofLen`, `Leaf`, `Node` | Common 6.5, 10.1, 13; v2.20 N87 |
| `semantic` | **Semantic checks after the schema (19 Nov, R203):** key ID against public key (`POLICY` roots, catalog signers, server job keys; `DEVICE_RECORD` executor key; es256 keys must be P-256 points), approver `key_id` = `wa:` of `credential_id`, RE2 validity, as written, of parameter patterns, `STANDING_APPROVAL` constraint patterns (N104) and `log_filters` exclude/redact (Go `regexp`), private `egress_rules` CIDRs (RFC 1918, fc00::/7), read-only scripts `unprivileged` (`E_TASK_INVALID`), RESULT output caps (`E_TOO_LARGE`). `Check(typ, canon.Value)`, `Validate(typ, payload)` (parse, schema, semantic), `RE2`, `PrivateCIDR`, `StructuredSize(v) (int, error)` (JCS byte length of a structured result, for the executor's cap check, N108), `CheckStructured(v) error` (the executor's check before signing: depth ≤ 15 then JCS size ≤ 256 KiB, `ErrStructuredDepth`/`ErrStructuredSize`, N112), `Depth(v)`, `MatchParam(pattern, value) (bool, error)` (the executor's anchored parameter matcher `^(?:pattern)$`; parameter defaults must match it, N110); code plus JSON pointer of the first failure | Common 4.5 step 6, 3, 5.4.1, 5.4.3, 7.1, 13; Client 9.1, 9.2 |
| `wua` | `NormalizeEndpoint(raw) (string, error)` (the WUServer value as signed in `source_endpoint`, N131), `InstallOutcome(structured) ok\|failed` (the gate's and stop rule's outcome, N130), `SelectUpdates(updates) (kept, truncated)`: the executor's cut of a `wua.scan`/`wua.install` list to the 100 most severe updates (Critical > Important > Moderate > Low > null, then `kb` in byte order with null last, then `update_id`), and the `truncated` flag | v2.26 N121 |
| `ids` | Digest format, UUIDv7 check, key IDs (`ed25519:`, `p256:`, `wa:`) | Common 4.3 |
| `refusal` | Refusal codes (19 Nov: the `E_APPROVAL_*` codes and `E_SAME_APPROVER`) | Common 12 |
| `risk` | Effective risk (V5: exceptions only for root scripts) | Common 7.1 |
| `artifact` | Artifact URL prefix matching | Common 5.4.2 |
| `revocation` | Contiguous revocations, checkpoint **sets** (`checkpoint_set`, `part`, `parts`, `checkpoint_base`; `Set.Check`), the prefix rule (`Set.CheckCoverage`, v2.11 N19: every part covers everything revoked up to its seq, checked by `mmp-sign` and the server's import), `VerifySource` for `mmp-sign` (v2.12 N24: a checkpoint draft's history verified against the POLICY chain, a baseline set and the ordinary revocations above it under the policy version recorded at import; contiguous seqs; v2.12 N28: revocation hash chain (`prev_digest`/`head_digest`, `E_REVOCATION_FORK` in `Install`), `mmp-sign` journal (`JournalEntry`, `JournalHash`) and the unvouched tail; v2.13 N31 anchored baseline, N32 recovery set, N33 journal truncation checks; v2.14 N34 `RecoveryHead` (recovery part head = SHA-256 of the JCS payload without `head_digest`, checked in `Install` and `VerifySource`), N35 recovered baselines; N36–N38 recovery set as baseline, executor-side trust-root and shape rule, domain-separated head (`RecoveryDomain`); v2.16 N40 latest-anchor rule in `VerifySource`, N41 `VerifyHistorical` for journal exports; v2.15 N39 `RecoveryHeadPayload` over the real signed payload (the contract; `RecoveryHead` is the model form for the state vectors): `VerifySource(policies, base, source, *Draft, SignContext) (Result, error)`), C2 signer rule, server-side `Delivery` (which checkpoint parts and revocations a device gets, resumable with a per-response limit) | Common 5.7, 10.1, Server 5.5, C2, v2.10 N7/N8 |
| `ingest` | LOGBATCH and INVENTORY ingest outcomes, gaps from the retention boundary (V6) | Server 5.6, Common 5.13 |
| `catalog` | Resumable catalog delivery, header first (V1) | Common 10.1 |
| `fleet` | Fleet reference revision for repo freshness, anti-poisoning | Server 9.7 |

Not in this increment: authorization phases (R126; approval expiry, distinct approvers and revoked approver keys are
`authz`'s, which passes `webauthn` the policy's current approvers), reboot proof (R143).

## Added for slice 1 (20 Nov 2026)
| Package | What | Spec |
|---|---|---|
| `payload` | Go structs for POLICY, BASELINE, DEVICE_RECORD, TASK, CATALOG, JOB, RESULT, STATUS; every member their schema allows, so a schema-valid payload always decodes (tests marshal each and run `semantic.Validate`) | Common 5 |
| `policy` | `VerifyFirst` (pinned roots), `VerifyNext` (version, old and new quorum, downgrade with `downgrade_ack`, incl. `require_device_bound` off), `RootKeys`, `CatalogKeys`, `JobKeysAt` (alg bound to the key), `CatalogThreshold`, `KeyFor` | Common 5.1, 6.4 |
| `baseline` | `Effective(baseline, classes)`: the most restrictive combination of booleans and time limits; windows come with slice 3 | Common 5.2 |
| `authz` | `Authenticate` (steps 1–2) and `AuthorizeJob(phase, …)` (steps 1–11; approval/standing modes, windows and artifacts refuse with their codes until their slices), `Params` (5.4.1 with `MatchParam`), `CompareVersions` | Common 8 |
| `proto` | Agent API bodies for work, results, heartbeat, errors | Common 10 |
| `ipc` | Framing (4-byte length, 20 MiB, strict parse) and op bodies | Common 11 |
| `authz.IntakeDigest` | N145: the digest a JOB refused at intake is reported under in `STATUS.intake_rejected` (object digest, or SHA-256 of the raw bytes) | Client 5.3 |
| `devtrust` | TEST ONLY since slice 2a (no command uses it): in-memory trust root, catalog signer and software approver for unit-test fixtures | Common 4, 5, 6 |

## Added for slice 2a (21 Nov 2026)
| Package | What | Spec |
|---|---|---|
| `signer` | The key backend interface of `mmp-sign` (`KeyID`, `Alg`, `Public`, `Sign` over the full signing input) and `SignEnvelope`; `Ed25519` wraps an in-memory key (the unlocked key file). A YubiKey backend comes later behind the same interface | Server 6.1 |
| `draft` | The unsigned draft of the round trip (`mmp-draft/v1`: payload, context, signatures so far); `Check` (schema and semantic checks, the POLICY chain from the configured trust root, versions, signatures present, TASK effective risk, ordinary REVOCATION chain) returning the signing `Rule` (quorums; the trust root as alternative for revocations), `Checked.Sign`, `Review` (the human-readable review: root-profile writable paths first, key/approver/threshold diffs, downgrade flag, full script with invisible characters escaped, line diffs) | Server 6.1, Common 5.1, 5.7, 7 |
| `revocation.CheckOrdinary` | What `mmp-sign` checks before signing an ordinary revocation: journal hash chain, key store copy (`journal_rolled_back` unless a restore is confirmed), history contiguous and linked, draft next and linked, `journal_ahead`, `journal_mismatch`, `journal_missing` | Server 6.1, HLD R181, R186 |
| `payload.Revocation` | REVOCATION struct (ordinary; checkpoint members for decoding) | Common 5.7 |

## Added for slice 2b (21 Nov 2026)
| Package | What | Spec |
|---|---|---|
| `authz` (approvals) | Step 5 mode `approval`: `VerifyApprovals` (every APPROVAL through `envelope.VerifyWebAuthn`, schema, expiry and `approval_max_age_s`, revoked keys, subject = job digest or batch root + count with `merkle.Verify`), `CheckRoles` (approve role; `require_distinct_approver` → `E_SAME_APPROVER`), `NeedFor`, `Need`; `AuthorizeJob(phase, raw, Auth{Approvals, BatchProof, Deferred}, …)` | Common 6, 8.1 |
| `approval` | The request bundle between server and `mmp-approve`; `Verify` (chain from the pinned root, baseline, catalog, device records, the executor's pipeline on every job, digests and Merkle root computed locally), `Render`, `Build` (D31), `BuildRecord` | Server 7.4, HLD 3.4.5 |
| `payload.Approval` | APPROVAL struct | Common 5.9 |
| `cborenc` | Minimal CBOR encoder (COSE keys, attestation objects) | RFC 8949 |
| `testauthn` | TEST ONLY: software WebAuthn authenticator (ES256, EdDSA, RS256; native and browser client data; `none`/`packed` registrations). Never in a release build | Common 6 |

Also: `refusal` has every code of Common 12 (`All`, `Known`, `WellFormed`); `ids.NewUUIDv7`; `canon` accepts
`json.RawMessage` members (any strictly parsed value, given its JCS bytes) so API and IPC bodies carry envelopes.

## Tests
`go test ./...` loads every set in `../ContractVectors/testvectors` (or `$MMP_VECTORS`): 27 sets, 1453 cases, all pass (counted 26 Nov 2026)
(19 Nov: `webauthn` 143 cases, `merkle` 73 cases from `ContractVectors/python/wavec.py`; 40 mutations of `webauthn`,
the `envelope` wiring and `merkle`, and 9 of the N97 sign-in rules, are each caught, listed in `ContractVectors/README.md`).
`checkpoint_delivery` (17 cases) runs end to end: `Delivery` on the server side, `Install` with signer counting on
the device, round after round, compared per round with the vectors.
The `canon` and `envelope` sets come from `ContractVectors/python/sigvec.py`, an independent Python implementation with
real signatures; the state-rule sets from `ContractVectors/python/gen.py`. Mutation check: dropping the alg-binding check
or sorting keys by code point instead of UTF-16 makes the tests fail. So does starting delivery at the newest part, always at part 1, or
resending ordinary revocations the checkpoint set already covers.
`schema` (598 cases), `log_level` (20 cases, N71), `wua_select` (9 cases, N121), `wua_endpoint` (26 cases, N131) and `wua_outcome` (12 cases, N130) comes from `ContractVectors/python/schemagen.py` with its own reference validator `schemas.py`; 20 mutations
of `schema` (dropping the required, forbidden or unknown-member check, reversing the member order, skipping cross-member
rules, uniqueness, a lower or upper bound, the `prev_digest`/`head_digest`/`started_boot`/`exe_switches` conditions, the
recovery-part shape, the `checkpoint_base` rule, the publishers/`hash_only` choice, the parameter default check, the
alg-to-key binding, the 86,400 s approval cap, the `queued_jobs.truncated` rule) each make the tests fail; so do 16 mutations of the N68–N70 decisions (LOGBATCH `level`/`fields`/`dropped`, HEALTH `load`/`cpu_percent`/`memory`/`disks`, STATUS `catalog_missing`/`key_storage`), 13 of N71–N73 (field-name pattern, reason presence and set, the level mapping) 6 of N74 (`isolation_reasons`: empty, duplicates, reason set, presence both ways, old single shape) 3 of N77 (`output.schema` accepted again in any form) and 11 of N89–N91 (`termination` and `structured_error` states and values, `structured` by state, the reason set and its limit) 3 of N94 (`structured_error: schema`) and 5 of N98 (`reboot_required` by state, type, exit 3010/1641).
`semantic` (230 cases) comes from `ContractVectors/python/semgen.py` with the reference `ref.semantic_check`; 48 mutations of
`semantic` (each key and ID check, the curve check, RE2 always valid, item patterns, redact, member order, CGNAT, host bits,
wider prefixes, prefix leading zeros, zones, the read-only rule in both directions, the cap boundary, U+FFFD accounting,
the reported stream, the structured cap and check order, four of the N104 standing-approval patterns three of `StructuredSize`, N108, nine of the N110 default check and `MatchParam`, six of the N112 depth rule) each make the tests fail.
`envelope` now knows `HEALTH` (Common 4.3, R164; 256 KiB, 13): it was missing from the supported types and limits.
The `wua.scan`/`wua.install` schemas (19 Nov) add 59 cases; 25 Go mutations of `schema/wua.go` and 7 of `schemas.py` are each caught, and `TestWUAScanWorstCase` pins the worst case within the caps at 249,981 JCS bytes (with `truncated`, N121). N121/N126 (`truncated`, the scan `reason`, `wua.SelectUpdates`) add 24 cases; 13 Go and 4 Python mutations of them are caught. N127/N129 (`wua.install` `reason`, `schema.BuiltinResult`) add 21 cases; 9 Go and 4 Python mutations caught. N130/N131 (`counts`, `source_endpoint`, `wua.NormalizeEndpoint`, `wua.InstallOutcome`) add 61 cases; 15 Go and 6 Python mutations caught, 3 more not observable (redundant inner checks); worst case now 250,510 JCS bytes. N132/N133 (staged judged by `counts`, `wsus` endpoint may be `null`) add 4 cases net; 4 Go and 3 Python mutations caught. N138/N139 (`source_used` nullable in any state, endpoint then `null`) add 17 cases; 4 Go and 1 Python mutations caught.

## Decisions the library makes where the spec is silent (change list C7)
- **L1** A signed payload that fails the strict parse (duplicate member, float, invalid UTF-8) is `E_NONCANONICAL`.
- **L2** Depth 16 counts objects and arrays; 16 nested pass, 17 refuse.
- **L3** The outer envelope has exactly `type, ver, installation_id, payload, sigs`, all required, case-sensitive; the
  outer JSON doesn't need to be canonical.
- **L4** Signature entries for unknown keys, with an alg other than the key's registered one, or WebAuthn entries (handled
  by a separate verifier) are ignored, never a refusal by themselves.

## Fixed compared with the PoC code
**WebAuthn and Merkle (19 Nov),** found by running the PoC's `wa.Verify` and `merkle.Verify` over the new vectors
(18 cases differ; the library follows the spec):
- client data decoded with `encoding/json`: case-insensitive names, so `{"type":"webauthn.create","Type":"webauthn.get",…}`
  and `{"Type":"webauthn.get",…}` were accepted; a `null` `crossOrigin` was accepted, a string one refused as invalid
  instead of `E_APPROVAL_ORIGIN`;
- no `require_device_bound` at all (BE, BS, the approver's `device_bound`): the recorded 1Password approvals pass there;
- no BS-without-BE check, no ED-flag/length check (bytes after the 37-byte header were accepted);
- ES256 didn't check the curve (a P-384 key registered as −7 verified), RS256 accepted 1024-bit keys;
- no check that an approver's `key_id` is `wa:` of its `credential_id`; a `sig` member on a WebAuthn entry and an invalid
  `user_handle` were ignored;
- Merkle digests parsed with `hex.DecodeString`, so uppercase hex was accepted; `merkle.Build` didn't refuse duplicate
  job IDs or digests and didn't sort (callers did).


`PoC-Approvals/internal/canon` decoded with `encoding/json`'s `DisallowUnknownFields`, which matches member names
case-insensitively: `{"device_id":"A","Device_id":"B"}` was accepted and one value silently won. It also refused any
U+FFFD, even a legitimate one. This library has its own parser and an exact member check (`canon/canon_test.go`).
