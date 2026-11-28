// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package risk

import (
	"testing"

	"mmp/common/internal/vectors"
)

func TestVectors(t *testing.T) {
	for _, c := range vectors.Load(t, "risk") {
		var in struct {
			Kind, Action, Network, Reboot string
			Declared, History             Level
			RunAs                         string `json:"run_as"`
			PolicyFloor                   Level  `json:"policy_floor"`
			SandboxRestricted             bool   `json:"sandbox_restricted"`
			SandboxEnforceable            bool   `json:"sandbox_enforceable"`
			Exception                     bool
		}
		var ex struct {
			Risk  Level
			Error string
		}
		vectors.Must(t, c.Input, &in)
		vectors.Must(t, c.Expect, &ex)
		r, e := Effective(Task{in.Kind, in.Action, in.Declared, in.RunAs, in.Network, in.Reboot, in.PolicyFloor, in.History, in.SandboxRestricted, in.SandboxEnforceable, in.Exception})
		if r != ex.Risk || string(e) != ex.Error {
			t.Errorf("%s: got %q/%q want %q/%q", c.Name, r, e, ex.Risk, ex.Error)
		}
	}
}
