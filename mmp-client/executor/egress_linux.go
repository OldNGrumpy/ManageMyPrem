// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package executor

import (
	"encoding/json"

	"mmp/client/egress"
	"mmp/client/executor/store"
	"mmp/common/payload"
)

// PushEgressRules sends the active egress_rules CONFIG_ITEM (at most one, N259) to mmp-egress over its control
// socket (LLD Client 7.2 set_rules), or clears the rules when none is active.
func (x *Executor) PushEgressRules(ctl string) error {
	ds, items, err := store.ActiveConfig(x.Store.DB, "egress_rules")
	if err != nil {
		return err
	}
	r := egress.Rules{}
	if len(items) == 1 {
		var e payload.EgressRules
		if err := json.Unmarshal(items[0].Body, &e); err != nil {
			return err
		}
		r.Body, r.Digest = &e, ds[0]
	}
	return egress.Call(ctl, egress.OpSetRules, r)
}
