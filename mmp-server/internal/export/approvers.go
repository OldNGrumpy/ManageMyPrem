// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package export

import (
	"fmt"

	"mmp/common/payload"
	"mmp/common/policy"
)

// ApproverGuard is mmp-admin export policy's safety net for approver removal (policy.ApproverShortfall). It refuses
// a next POLICY that leaves too few approvers when it makes things worse than the current one: the current POLICY
// had enough, or next has fewer approve-role users. A first POLICY, or one that keeps an existing shortfall without
// making it worse (a bootstrap adding only a device-record approver), gets a warning instead. allow
// (--allow-no-approvers) turns the refusal into a warning.
func ApproverGuard(cur, next *payload.Policy, allow bool) (warning string, err error) {
	why := policy.ApproverShortfall(next)
	if why == "" {
		return "", nil
	}
	worse := cur != nil && (policy.ApproverShortfall(cur) == "" || policy.ApproveUsers(next) < policy.ApproveUsers(cur))
	if worse && !allow {
		return "", fmt.Errorf("refused: %s (POLICY %d has %d approve-role user(s), this one %d). Privileged tasks and jobs "+
			"outside their window always need an approval and would wait until they lapse. Check --remove-key and "+
			"--mode/--require-distinct-approver, or pass --allow-no-approvers if this is intended",
			why, cur.PolicyVersion, policy.ApproveUsers(cur), policy.ApproveUsers(next))
	}
	return "WARNING: " + why, nil
}
