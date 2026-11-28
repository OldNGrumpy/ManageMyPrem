// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package update

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// Linux installs deb or rpm packages. The install runs as a transient systemd unit, so it survives the executor's
// restart (LLD Client 8.9 step 5); the watchdog is the packaged mmp-watchdog.timer, which runs every minute and does
// nothing without an armed update, so Arm and Disarm have nothing to do.
type Linux struct {
	Pkg string // deb or rpm; empty: dpkg if present, else rpm
}

// Detect picks deb or rpm by the package manager present.
func Detect() *Linux {
	if _, err := exec.LookPath("dpkg"); err == nil {
		return &Linux{Pkg: "deb"}
	}
	return &Linux{Pkg: "rpm"}
}

func (l *Linux) Ext() string { return l.Pkg }

func (l *Linux) cmd(pkg string) []string {
	if l.Pkg == "deb" {
		return []string{"/usr/bin/dpkg", "-i", "--force-confold", pkg}
	}
	return []string{"/usr/bin/rpm", "-U", "--replacepkgs", "--oldpackage", pkg}
}

func (l *Linux) Install(pkg string) error {
	args := append([]string{"--unit", "mmp-update-" + filepath.Base(filepath.Dir(pkg)) + "-" + randSuffix(), "--collect", "--no-block",
		"--property=KillMode=process"}, l.cmd(pkg)...)
	out, err := exec.Command("/usr/bin/systemd-run", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemd-run: %v: %s", err, out)
	}
	return nil
}

func (l *Linux) Reinstall(pkg string) error {
	c := l.cmd(pkg)
	out, err := exec.Command(c[0], c[1:]...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %v: %s", c[0], err, out)
	}
	return nil
}

func (l *Linux) Arm(string) error { return nil }
func (l *Linux) Disarm() error    { return nil }

func randSuffix() string {
	b := make([]byte, 4)
	f, err := os.Open("/dev/urandom")
	if err == nil {
		f.Read(b)
		f.Close()
	}
	return fmt.Sprintf("%x", b)
}
