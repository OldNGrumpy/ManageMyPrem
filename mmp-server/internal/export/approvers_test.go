// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package export

import (
	"strings"
	"testing"

	"mmp/common/payload"
	"mmp/common/webauthn"
)

func TestApproverGuard(t *testing.T) {
	pol := func(v int64, distinct bool, as ...webauthn.Approver) *payload.Policy {
		p := &payload.Policy{PolicyVersion: v, Approvers: as}
		p.ApprovalRules.RequireDistinctApprover = distinct
		return p
	}
	ap := func(user string, roles ...string) webauthn.Approver {
		return webauthn.Approver{KeyID: "wa:" + user, UserID: user, DisplayName: user, Roles: roles}
	}
	ada, bob, bot := ap("ada", "approve", "request", "device_record"), ap("bob", "approve", "request"), ap("bot", "device_record")
	for _, c := range []struct {
		name      string
		cur, next *payload.Policy
		allow     bool
		refused   string
		warning   string
	}{
		{"first POLICY without approvers", nil, pol(1, false), false, "", "WARNING: after this POLICY no approver can approve jobs"},
		{"bootstrap adds a device-record bot", pol(1, false), pol(2, false, bot), false, "", "WARNING: after this POLICY no approver can approve jobs"},
		{"adds an approver", pol(2, false, bot), pol(3, false, bot, ada), false, "", ""},
		{"removes the bot", pol(3, false, bot, ada), pol(4, false, ada), false, "", ""},
		{"removes the only approver", pol(3, false, bot, ada), pol(4, false, bot), false, "no approver can approve jobs (POLICY 3 has 1 approve-role user(s), this one 0)", ""},
		{"removes the only approver, allowed", pol(3, false, bot, ada), pol(4, false, bot), true, "", "WARNING: after this POLICY no approver can approve jobs"},
		{"hardened with one approver", pol(4, false, ada), pol(5, true, ada), false, "hardened mode needs 2 approvers, this POLICY leaves 1", ""},
		{"hardened with two", pol(4, false, ada, bob), pol(5, true, ada, bob), false, "", ""},
		{"hardened, removes one of two", pol(5, true, ada, bob), pol(6, true, ada), false, "hardened mode needs 2 approvers, this POLICY leaves 1", ""},
		{"already short, removes the last approver", pol(5, true, ada), pol(6, true), false, "no approver can approve jobs", ""},
		{"already short, unchanged", pol(5, true, ada), pol(6, true, ada), false, "", "WARNING: hardened mode needs 2 approvers, this POLICY leaves 1"},
	} {
		w, err := ApproverGuard(c.cur, c.next, c.allow)
		switch {
		case c.refused != "" && (err == nil || !strings.Contains(err.Error(), c.refused) || !strings.Contains(err.Error(), "--allow-no-approvers")):
			t.Errorf("%s: want refusal %q, got %v", c.name, c.refused, err)
		case c.refused == "" && err != nil:
			t.Errorf("%s: refused: %v", c.name, err)
		case c.refused == "" && w != c.warning:
			t.Errorf("%s: warning %q, want %q", c.name, w, c.warning)
		}
	}
}
