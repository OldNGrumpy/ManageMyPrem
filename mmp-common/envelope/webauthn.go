// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package envelope

import (
	"errors"
	"sort"

	"mmp/common/refusal"
	"mmp/common/webauthn"
)

// WebAuthnEntry is the outcome of one signature entry with alg "webauthn".
type WebAuthnEntry struct {
	KeyID  string
	Code   refusal.Code // refusal.OK when the assertion is valid
	Err    error
	Result webauthn.Result // set when Code is refusal.OK
}

// WebAuthnOutcome is step 4 of Common 4.5 for approver signatures.
//   - APPROVAL: exactly one entry, of kind webauthn (5.9, N85), valid, and by the approver named in user_id; Code is the
//     refusal otherwise, and ValidKeys holds the one key when Code is refusal.OK.
//   - STANDING_APPROVAL, DEVICE_RECORD: every webauthn entry is checked and reported; entries that fail don't count
//     and don't refuse (4.4, N88). ValidKeys holds the distinct valid keys; the caller applies the threshold (4.3).
//   - Other types: webauthn entries are ignored (4.4); nothing is reported.
type WebAuthnOutcome struct {
	Code      refusal.Code
	Err       error
	Entries   []WebAuthnEntry
	ValidKeys []string
}

// VerifyWebAuthn verifies the envelope's WebAuthn entries with package webauthn: the challenge is the object digest
// (4.2, 6.1), kind and role come from the type and, for APPROVAL, its payload (webauthn.Purpose); counters holds the
// highest sign count seen per key ID. ValidKeys (Ed25519/ES256) is unchanged and still ignores these entries.
func (o *Opened) VerifyWebAuthn(approvers []webauthn.Approver, rules webauthn.Rules, counters map[string]uint32) WebAuthnOutcome {
	var out WebAuthnOutcome
	kind, role, userID, ok, code, err := webauthn.Purpose(o.Env.Type, o.PayloadBytes)
	if !ok {
		return out
	}
	if code != refusal.OK {
		out.Code, out.Err = code, err
		return out
	}
	isApproval := o.Env.Type == "APPROVAL"
	if isApproval && (len(o.Env.Sigs) != 1 || o.Env.Sigs[0].Alg != "webauthn") {
		out.Code, out.Err = refusal.ApprovalInvalid, errors.New("envelope: an APPROVAL carries exactly one WebAuthn entry")
		return out
	}
	seen := map[string]bool{}
	for _, s := range o.Env.Sigs {
		if s.Alg != "webauthn" {
			continue
		}
		e := webauthn.Entry{KeyID: s.KeyID, AuthenticatorData: s.AuthenticatorData, ClientDataJSON: s.ClientDataJSON,
			Signature: s.Signature, UserHandle: s.UserHandle, Sig: s.Sig}
		res, c, err := webauthn.VerifyAssertion(e, approvers, rules, webauthn.Request{
			Challenge: o.Digest, Kind: kind, Role: role, StoredCounter: counters[s.KeyID]})
		out.Entries = append(out.Entries, WebAuthnEntry{KeyID: s.KeyID, Code: c, Err: err, Result: res})
		if c == refusal.OK {
			seen[res.KeyID] = true
		}
	}
	if isApproval {
		e := out.Entries[0]
		switch {
		case e.Code != refusal.OK:
			out.Code, out.Err = e.Code, e.Err
		case e.Result.UserID != userID:
			out.Code, out.Err = refusal.ApprovalInvalid, errors.New("envelope: user_id is not the signing key's approver")
		default:
			out.ValidKeys = []string{e.Result.KeyID}
		}
		return out
	}
	for k := range seen {
		out.ValidKeys = append(out.ValidKeys, k)
	}
	sort.Strings(out.ValidKeys)
	return out
}
