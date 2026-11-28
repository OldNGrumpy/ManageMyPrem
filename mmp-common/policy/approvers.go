// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package policy

import (
	"fmt"
	"slices"

	"mmp/common/payload"
)

// ApproveUsers is the number of distinct users with an approver key holding the approve role.
func ApproveUsers(p *payload.Policy) int {
	return len(usersWith(p, "approve"))
}

func usersWith(p *payload.Policy, roles ...string) map[string]bool {
	u := map[string]bool{}
	for _, a := range p.Approvers {
		for _, r := range roles {
			if slices.Contains(a.Roles, r) {
				u[a.UserID] = true
			}
		}
	}
	return u
}

// ApproverShortfall says why p leaves too few approvers for approval-mode jobs, or "" when it doesn't.
//
// Approval-mode jobs are always possible, whatever the BASELINE says: a privileged task always needs an approval
// (Common 8.1, authz.NeedFor), and so does every job created outside its window (D25). So a POLICY needs at least one
// user with the approve role. With approval_rules.require_distinct_approver (hardened mode, Common 8.1 step 5) a job
// also needs a request-role approval by a different user, so it needs an approve-role user and a request-role user
// who are not the same person.
//
// It is a check on intent, not a validity rule: mmp-admin export refuses such a POLICY unless told otherwise, and
// mmp-sign review warns, but the trust root decides.
func ApproverShortfall(p *payload.Policy) string {
	approve := usersWith(p, "approve")
	if len(approve) == 0 {
		return "after this POLICY no approver can approve jobs"
	}
	if !p.ApprovalRules.RequireDistinctApprover {
		return ""
	}
	request := usersWith(p, "request")
	for a := range approve {
		for r := range request {
			if a != r {
				return ""
			}
		}
	}
	if n := len(usersWith(p, "approve", "request")); n < 2 {
		return fmt.Sprintf("hardened mode needs 2 approvers, this POLICY leaves %d", n)
	}
	return "hardened mode needs 2 approvers (the approve and the request role held by different users), this POLICY has no such pair"
}
