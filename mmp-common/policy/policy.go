// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package policy verifies the POLICY chain (LLD Common 5.1, policy.VerifyNext) and gives the keys a policy trusts
// for each role. Executor (install) and server (import, LLD Server 6.1) run the same code.
package policy

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"encoding/base64"
	"errors"
	"math/big"
	"slices"

	"mmp/common/canon"
	"mmp/common/envelope"
	"mmp/common/payload"
	"mmp/common/refusal"
	"mmp/common/semantic"
)

var b64 = base64.RawURLEncoding.Strict()

// Verified is a POLICY envelope that passed Common 4.5 and 5.1.
type Verified struct {
	Opened     *envelope.Opened
	Policy     *payload.Policy
	Downgraded bool // the policy lowers security (and carries downgrade_ack); W_DOWNGRADE
}

// edKey builds an envelope key from a schema-valid ed25519 (key_id, pub) pair.
func edKey(id, pub string) (envelope.Key, bool) {
	raw, err := b64.DecodeString(pub)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return envelope.Key{}, false
	}
	return envelope.Key{ID: id, Alg: "ed25519", Ed: ed25519.PublicKey(raw)}, true
}

// KeyFor builds an envelope key for alg "ed25519" or "es256" (65-byte uncompressed point).
func KeyFor(id, alg, pub string) (envelope.Key, bool) {
	if alg == "ed25519" {
		return edKey(id, pub)
	}
	raw, err := b64.DecodeString(pub)
	if alg != "es256" || err != nil || len(raw) != 65 || raw[0] != 4 {
		return envelope.Key{}, false
	}
	x, y := new(big.Int).SetBytes(raw[1:33]), new(big.Int).SetBytes(raw[33:])
	if !elliptic.P256().IsOnCurve(x, y) {
		return envelope.Key{}, false
	}
	return envelope.Key{ID: id, Alg: "es256", P256: &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}}, true
}

// RootKeys are the trust root keys (POLICY, BASELINE, recovery parts).
func RootKeys(p *payload.Policy) map[string]envelope.Key {
	out := map[string]envelope.Key{}
	for _, k := range p.Roots.Keys {
		if key, ok := edKey(k.KeyID, k.Pub); ok {
			out[k.KeyID] = key
		}
	}
	return out
}

// CatalogKeys are the catalog signer keys (TASK, CONFIG_ITEM, CATALOG, ordinary REVOCATION).
func CatalogKeys(p *payload.Policy) map[string]envelope.Key {
	out := map[string]envelope.Key{}
	for _, k := range p.CatalogSigners {
		if key, ok := edKey(k.KeyID, k.Pub); ok {
			out[k.KeyID] = key
		}
	}
	return out
}

// JobKeysAt are the server job keys valid at t (not_before ≤ t ≤ not_after), each with its registered alg
// (JOB, SETTINGS, CANCEL; Common 8 step 2).
func JobKeysAt(p *payload.Policy, t int64) map[string]envelope.Key {
	out := map[string]envelope.Key{}
	for _, k := range p.ServerJobKeys {
		if t < k.NotBefore || t > k.NotAfter {
			continue
		}
		if key, ok := KeyFor(k.KeyID, k.Alg, k.Pub); ok {
			out[k.KeyID] = key
		}
	}
	return out
}

// CatalogThreshold is the number of catalog signers an item of the given effective risk needs (Common 4.3, 7).
func CatalogThreshold(p *payload.Policy, risk string) int64 {
	if n, ok := p.CatalogThresholds[risk]; ok {
		return n
	}
	return p.CatalogThresholds["privileged"]
}

// parse runs Common 4.5 steps 1–3 and 6 plus the semantic checks for a POLICY.
func parse(raw []byte, installation string) (*envelope.Opened, *payload.Policy, refusal.Code, error) {
	o, code, err := envelope.Open(raw, installation)
	if code != refusal.OK {
		return nil, nil, code, err
	}
	if o.Env.Type != "POLICY" {
		return nil, nil, refusal.Envelope, errors.New("policy: not a POLICY")
	}
	var p payload.Policy
	if code, _, err := o.DecodeChecked(&p); code != refusal.OK {
		return nil, nil, code, err
	}
	v, _ := canon.Parse(o.PayloadBytes)
	if code, path := semantic.Check("POLICY", v); code != refusal.OK {
		return nil, nil, code, errors.New("policy: semantic check failed at " + path)
	}
	return o, &p, refusal.OK, nil
}

// VerifyFirst accepts the first policy: signed by its own roots' threshold, counting only keys pinned in the
// installer (trust.json; Common 5.1 step 5). pinned are trust root key IDs.
func VerifyFirst(raw []byte, installation string, pinned []string) (*Verified, refusal.Code, error) {
	o, p, code, err := parse(raw, installation)
	if code != refusal.OK {
		return nil, code, err
	}
	keys := map[string]envelope.Key{}
	for id, k := range RootKeys(p) {
		if slices.Contains(pinned, id) {
			keys[id] = k
		}
	}
	if int64(len(o.ValidKeys(keys))) < p.Roots.Threshold {
		return nil, refusal.SigThreshold, errors.New("policy: first policy not signed by the pinned trust root")
	}
	return &Verified{Opened: o, Policy: p}, refusal.OK, nil
}

// VerifyNext is policy.VerifyNext (Common 5.1): version increases; signed by the current roots' threshold; when
// the roots change, also by the candidate's; a policy that lowers security needs downgrade_ack.
func VerifyNext(current *payload.Policy, raw []byte, installation string) (*Verified, refusal.Code, error) {
	o, p, code, err := parse(raw, installation)
	if code != refusal.OK {
		return nil, code, err
	}
	if p.PolicyVersion <= current.PolicyVersion {
		return nil, refusal.VersionRollback, errors.New("policy: version not higher than held")
	}
	if int64(len(o.ValidKeys(RootKeys(current)))) < current.Roots.Threshold {
		return nil, refusal.SigThreshold, errors.New("policy: not signed by the current trust root threshold")
	}
	if !sameRoots(current.Roots, p.Roots) && int64(len(o.ValidKeys(RootKeys(p)))) < p.Roots.Threshold {
		return nil, refusal.SigThreshold, errors.New("policy: root rotation not signed by the new roots")
	}
	down := Downgrade(current, p)
	if down && (p.DowngradeAck == nil || !*p.DowngradeAck) {
		return nil, refusal.DowngradeUnacked, errors.New("policy: lowers security without downgrade_ack")
	}
	return &Verified{Opened: o, Policy: p, Downgraded: down}, refusal.OK, nil
}

func sameRoots(a, b payload.Roots) bool {
	if a.Threshold != b.Threshold || len(a.Keys) != len(b.Keys) {
		return false
	}
	ids := map[string]string{}
	for _, k := range a.Keys {
		ids[k.KeyID] = k.Pub
	}
	for _, k := range b.Keys {
		if pub, ok := ids[k.KeyID]; !ok || pub != k.Pub {
			return false
		}
	}
	return true
}

// Downgrade reports whether next lowers security against cur (Common 5.1 step 4): hardened → simple, a lower root
// or catalog threshold, require_distinct_approver or require_device_bound (6.4) removed, or browser origins allowed
// for a kind that didn't allow them.
func Downgrade(cur, next *payload.Policy) bool {
	if cur.Mode == "hardened" && next.Mode == "simple" || next.Roots.Threshold < cur.Roots.Threshold {
		return true
	}
	for _, r := range []string{"read-only", "change", "privileged"} {
		if next.CatalogThresholds[r] < cur.CatalogThresholds[r] {
			return true
		}
	}
	if cur.ApprovalRules.RequireDistinctApprover && !next.ApprovalRules.RequireDistinctApprover {
		return true
	}
	if cur.ApprovalRules.RequireDeviceBound && !next.ApprovalRules.RequireDeviceBound { // Common 6.4
		return true
	}
	for kind, srcs := range next.ApprovalRules.Allowed {
		if slices.Contains(srcs, "browser") && !slices.Contains(cur.ApprovalRules.Allowed[kind], "browser") {
			return true
		}
	}
	return false
}
