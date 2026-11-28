// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package policy

import (
	"testing"

	"mmp/common/payload"
	"mmp/common/webauthn"
)

func TestApproverShortfall(t *testing.T) {
	ap := func(user string, roles ...string) webauthn.Approver {
		return webauthn.Approver{KeyID: "wa:" + user, UserID: user, Roles: roles}
	}
	for _, c := range []struct {
		name     string
		distinct bool
		appr     []webauthn.Approver
		want     string
		users    int
	}{
		{"none", false, nil, "after this POLICY no approver can approve jobs", 0},
		{"device_record only", false, []webauthn.Approver{ap("bot", "device_record")}, "after this POLICY no approver can approve jobs", 0},
		{"request only", false, []webauthn.Approver{ap("a", "request")}, "after this POLICY no approver can approve jobs", 0},
		{"one approver", false, []webauthn.Approver{ap("a", "approve", "request")}, "", 1},
		{"hardened, none", true, nil, "after this POLICY no approver can approve jobs", 0},
		{"hardened, one", true, []webauthn.Approver{ap("a", "approve", "request")}, "hardened mode needs 2 approvers, this POLICY leaves 1", 1},
		{"hardened, one user two keys", true, []webauthn.Approver{ap("a", "approve"), {KeyID: "wa:a2", UserID: "a", Roles: []string{"request"}}},
			"hardened mode needs 2 approvers, this POLICY leaves 1", 1},
		{"hardened, two approve only", true, []webauthn.Approver{ap("a", "approve"), ap("b", "approve")},
			"hardened mode needs 2 approvers (the approve and the request role held by different users), this POLICY has no such pair", 2},
		{"hardened, pair", true, []webauthn.Approver{ap("a", "approve"), ap("b", "request")}, "", 1},
		{"hardened, two full", true, []webauthn.Approver{ap("a", "approve", "request"), ap("b", "approve", "request")}, "", 2},
	} {
		p := &payload.Policy{Approvers: c.appr}
		p.ApprovalRules.RequireDistinctApprover = c.distinct
		if got := ApproverShortfall(p); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
		if got := ApproveUsers(p); got != c.users {
			t.Errorf("%s: ApproveUsers %d, want %d", c.name, got, c.users)
		}
	}
}
