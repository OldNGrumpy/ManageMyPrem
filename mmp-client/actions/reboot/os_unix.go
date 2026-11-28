// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows

package reboot

import (
	"fmt"
	"os/exec"
	"strings"
)

// Systemd restarts through shutdown(8) (systemd-logind): `shutdown -r +<minutes> <message>`, which also warns the
// logged-in users (wall), LLD Client 8.8.
type Systemd struct{}

func (Systemd) Reboot(warnS int64, message string) error {
	when := "now"
	if m := (warnS + 59) / 60; m > 0 {
		when = fmt.Sprintf("+%d", m)
	}
	out, err := exec.Command("shutdown", "-r", when, message).CombinedOutput()
	if err != nil {
		return fmt.Errorf("shutdown -r %s: %v: %s", when, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (Systemd) Cancel() error { return exec.Command("shutdown", "-c").Run() }
