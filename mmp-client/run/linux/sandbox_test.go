// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build linux

package linux

import "testing"

func TestAllowedEnv(t *testing.T) {
	for k, want := range map[string]bool{"PATH": true, "HOME": true, "MMP_P_X": true, "MMP_RESULT": true,
		"INVOCATION_ID": false, "USER": false, "LD_PRELOAD": false, "SYSTEMD_EXEC_PID": false} {
		if allowedEnv(k) != want {
			t.Errorf("%s", k)
		}
	}
}

func TestInterpreter(t *testing.T) {
	if c, _ := interpreter("bash", "/x"); len(c) != 4 || c[0] != "/bin/bash" || c[1] != "--noprofile" {
		t.Fatal(c)
	}
	if _, err := interpreter("powershell", "/x"); err == nil {
		t.Fatal("powershell on Linux")
	}
}
