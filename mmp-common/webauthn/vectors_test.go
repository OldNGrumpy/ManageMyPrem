// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package webauthn_test

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/internal/vectors"
	"mmp/common/refusal"
	"mmp/common/webauthn"
)

type entryExpect struct {
	KeyID             string       `json:"key_id"`
	Code              refusal.Code `json:"code"`
	UserID            string       `json:"user_id,omitempty"`
	Origin            string       `json:"origin,omitempty"`
	SignCount         uint32       `json:"sign_count,omitempty"`
	CounterRegression bool         `json:"counter_regression,omitempty"`
}

type expect struct {
	Code      refusal.Code  `json:"code"`
	Entries   []entryExpect `json:"entries"`
	ValidKeys []string      `json:"valid_keys"`
}

// TestVectors runs every webauthn case through envelope.Open and Opened.VerifyWebAuthn: the challenge is the
// envelope's object digest, kind and role come from the envelope.
func TestVectors(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(vectors.Dir(t), "webauthn.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		ApproverSets map[string][]webauthn.Approver `json:"approver_sets"`
		RuleSets     map[string]webauthn.Rules      `json:"rule_sets"`
	}
	vectors.Must(t, b, &file)
	cases := vectors.Load(t, "webauthn")
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			var in struct {
				LoginChallenge *struct {
					Nonce string `json:"nonce_b64"`
					Host  string `json:"host"`
				} `json:"login_challenge"`
				Login *struct {
					Entry envelope.Sig `json:"entry"`
					Nonce string       `json:"nonce_b64"`
					Host  string       `json:"host"`
				} `json:"login"`
				Envelope     string            `json:"envelope_b64"`
				Installation string            `json:"installation_id"`
				Approvers    string            `json:"approvers"`
				Rules        string            `json:"rules"`
				Counters     map[string]uint32 `json:"counters"`
			}
			vectors.Must(t, c.Input, &in)
			if in.LoginChallenge != nil {
				var want struct {
					Challenge string `json:"challenge"`
					Error     string `json:"error"`
				}
				vectors.Must(t, c.Expect, &want)
				nonce, _ := webauthn.B64.DecodeString(in.LoginChallenge.Nonce)
				ch, err := webauthn.LoginChallenge(nonce, in.LoginChallenge.Host)
				if (err != nil) != (want.Error != "") || err == nil && ids.FormatDigest(ch[:]) != want.Challenge {
					t.Fatalf("got %x %v, want %+v", ch, err, want)
				}
				return
			}
			var want expect
			vectors.Must(t, c.Expect, &want)
			if want.Entries == nil {
				want.Entries = []entryExpect{}
			}
			rules, ok := file.RuleSets[in.Rules]
			approvers, ok2 := file.ApproverSets[in.Approvers]
			if !ok || !ok2 {
				t.Fatalf("rule set %q / approver set %q", in.Rules, in.Approvers)
			}
			if in.Login != nil {
				s := in.Login.Entry
				nonce, _ := webauthn.B64.DecodeString(in.Login.Nonce)
				res, code, err := webauthn.VerifyLogin(webauthn.Entry{KeyID: s.KeyID, AuthenticatorData: s.AuthenticatorData,
					ClientDataJSON: s.ClientDataJSON, Signature: s.Signature, UserHandle: s.UserHandle, Sig: s.Sig},
					approvers, rules, nonce, in.Login.Host, in.Counters[s.KeyID])
				got := expect{Code: code, Entries: []entryExpect{}, ValidKeys: []string{}}
				x := entryExpect{KeyID: s.KeyID, Code: code}
				if code == refusal.OK {
					x.KeyID, x.UserID, x.Origin, x.SignCount, x.CounterRegression = res.KeyID, res.UserID, res.Origin, res.SignCount, res.CounterRegression
					got.ValidKeys = []string{res.KeyID}
				}
				if _, cerr := webauthn.LoginChallenge(nonce, in.Login.Host); cerr == nil { // no entry result when the challenge can't be built
					got.Entries = append(got.Entries, x)
				}
				if !reflect.DeepEqual(got, want) {
					t.Errorf("got  %+v\nwant %+v (%v)", got, want, err)
				}
				return
			}
			raw, err := envelope.B64.DecodeString(in.Envelope)
			if err != nil {
				t.Fatal(err)
			}
			o, code, err := envelope.Open(raw, in.Installation)
			if code != refusal.OK {
				t.Fatalf("open: %s %v", code, err)
			}
			out := o.VerifyWebAuthn(approvers, rules, in.Counters)
			got := expect{Code: out.Code, Entries: []entryExpect{}, ValidKeys: out.ValidKeys}
			for _, e := range out.Entries {
				x := entryExpect{KeyID: e.KeyID, Code: e.Code}
				if e.Code == refusal.OK {
					x.UserID, x.Origin, x.SignCount, x.CounterRegression = e.Result.UserID, e.Result.Origin, e.Result.SignCount, e.Result.CounterRegression
				}
				got.Entries = append(got.Entries, x)
			}
			if got.ValidKeys == nil {
				got.ValidKeys = []string{}
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("got  %+v\nwant %+v (%v)", got, want, out.Err)
			}
		})
	}
	t.Logf("%d cases", len(cases))
}

func TestAllowedOrigins(t *testing.T) {
	r := webauthn.Rules{Origins: map[string][]string{"browser": {"https://a"}, "client": {"mmp-approve:"}},
		Allowed: map[string][]string{"job": {"client", "browser"}, "batch": {"client"}}}
	if got := r.AllowedOrigins("job"); !reflect.DeepEqual(got, []string{"mmp-approve:", "https://a"}) {
		t.Fatal(got)
	}
	if got := r.AllowedOrigins("standing_approval"); got != nil {
		t.Fatal("a kind without an allowed list has no origins", got)
	}
}
