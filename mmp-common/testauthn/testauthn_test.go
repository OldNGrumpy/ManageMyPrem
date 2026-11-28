// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package testauthn

import (
	"crypto/sha256"
	"path/filepath"
	"testing"

	"mmp/common/refusal"
	"mmp/common/webauthn"
)

const userID = "01928f3e-0000-7000-8000-000000000001"

// Assertions of every algorithm, in both client data forms, pass mmp-common's verifier (Common 6.2), and a sign-in
// assertion passes VerifyLogin but never VerifyAssertion.
func TestAssertionsVerify(t *testing.T) {
	rules := webauthn.Rules{RPID: "mmp.example.test", Origins: map[string][]string{"browser": {"https://mmp.example.test"}, "client": {NativeOrigin}},
		Allowed: map[string][]string{"job": {"browser", "client"}}}
	digest := sha256.Sum256([]byte("job"))
	for _, alg := range []int{webauthn.AlgES256, webauthn.AlgEdDSA, webauthn.AlgRS256} {
		for _, browser := range []bool{false, true} {
			a := MustNew(alg)
			a.Browser = browser
			origin := NativeOrigin
			if browser {
				origin = "https://mmp.example.test"
			}
			apps := []webauthn.Approver{a.Approver(userID, "alice", true, "approve")}
			s, err := a.Assert("mmp.example.test", origin, digest[:])
			if err != nil {
				t.Fatal(err)
			}
			e := webauthn.Entry{KeyID: s.KeyID, AuthenticatorData: s.AuthenticatorData, ClientDataJSON: s.ClientDataJSON, Signature: s.Signature}
			res, code, err := webauthn.VerifyAssertion(e, apps, rules, webauthn.Request{Challenge: digest, Kind: webauthn.KindJob, Role: "approve"})
			if code != refusal.OK || res.SignCount != 1 || res.Origin != origin {
				t.Fatalf("alg %d browser %v: %s %v", alg, browser, code, err)
			}
			nonce := make([]byte, 32)
			ch, _ := webauthn.LoginChallenge(nonce, "mmp.example.test")
			ls, _ := a.Assert("mmp.example.test", origin, ch[:])
			le := webauthn.Entry{KeyID: ls.KeyID, AuthenticatorData: ls.AuthenticatorData, ClientDataJSON: ls.ClientDataJSON, Signature: ls.Signature}
			if _, code, err := webauthn.VerifyLogin(le, apps, rules, nonce, "MMP.Example.Test", 1); code != refusal.OK {
				t.Fatalf("login: %s %v", code, err)
			}
			if _, code, _ := webauthn.VerifyAssertion(le, apps, rules, webauthn.Request{Challenge: digest, Kind: webauthn.KindJob, Role: "approve"}); code != refusal.ApprovalInvalid {
				t.Fatalf("sign-in accepted as approval: %s", code)
			}
		}
	}
	// A synced passkey sets BE and BS; device-bound policies refuse it.
	a := MustNew(webauthn.AlgEdDSA)
	a.BackupEligible = true
	s, _ := a.Assert("mmp.example.test", NativeOrigin, digest[:])
	rules.RequireDeviceBound = true
	_, code, _ := webauthn.VerifyAssertion(webauthn.Entry{KeyID: s.KeyID, AuthenticatorData: s.AuthenticatorData, ClientDataJSON: s.ClientDataJSON,
		Signature: s.Signature}, []webauthn.Approver{a.Approver(userID, "a", true, "approve")}, rules,
		webauthn.Request{Challenge: digest, Kind: webauthn.KindJob, Role: "approve"})
	if code != refusal.ApprovalNotDeviceBound {
		t.Fatal(code)
	}
}

func TestSaveLoadCreate(t *testing.T) {
	a := MustNew(webauthn.AlgES256)
	a.Counter = 7
	p := filepath.Join(t.TempDir(), "a.json")
	a.Save(p)
	b, err := Load(p)
	if err != nil || b.Counter != 7 || b.KeyID() != a.KeyID() {
		t.Fatal(err)
	}
	ca, _ := NewTestCA()
	for _, c := range []*TestCA{nil, ca} {
		r, err := b.Create("mmp.example.test", NativeOrigin, []byte("challenge-challenge-challenge-32"), c)
		if err != nil || len(r.AttestationObject) < 100 || r.AuthenticatorData[32]&webauthn.FlagAT == 0 {
			t.Fatal(err)
		}
	}
}
