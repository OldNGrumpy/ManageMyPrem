// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package executor

import (
	"strings"
	"testing"

	"mmp/client/actions/pkg"
)

// A network step passes no file descriptors to PID 1 (no --pipe): on SELinux systems dbus-broker refused the
// executor's pipes and systemd-run failed with "Connection reset by peer" (rhel-host, 23 Nov). PID 1 writes the
// output files itself.
func TestPkgUnitArgsPassNoFDs(t *testing.T) {
	a := pkgUnitArgs("mmp-task-r-1.service", "/d/proxy.env", "/d/step-1.out", "/d/step-1.err",
		pkg.Step{Argv: []string{"dnf", "makecache"}, Env: []string{"X=1"}, Network: true})
	j := strings.Join(a, " ")
	for _, bad := range []string{"--pipe", "--pty", "-P "} {
		if strings.Contains(j+" ", bad) {
			t.Fatalf("%s passes stdio to PID 1: %s", bad, j)
		}
	}
	for _, want := range []string{"--wait", "--property=StandardInput=null", "--property=StandardOutput=file:/d/step-1.out",
		"--property=StandardError=file:/d/step-1.err", "--property=EnvironmentFile=/d/proxy.env", "--property=IPAddressDeny=any",
		"--setenv=X=1", "-- dnf makecache"} {
		if !strings.Contains(j, want) {
			t.Fatalf("missing %q in %s", want, j)
		}
	}
}

// N346: a local step runs as a unit too, with no network at all and without the proxy credentials; every step unit
// keeps no core file (N152).
func TestPkgUnitArgsLocalStep(t *testing.T) {
	j := strings.Join(pkgUnitArgs("mmp-task-r-2.service", "/d/proxy.env", "/d/o", "/d/e",
		pkg.Step{Argv: []string{"dpkg-query", "-W"}}), " ")
	for _, bad := range []string{"EnvironmentFile", "IPAddressAllow"} {
		if strings.Contains(j, bad) {
			t.Fatalf("local step has %s: %s", bad, j)
		}
	}
	for _, want := range []string{"--property=IPAddressDeny=any", "--property=LimitCORE=0", "--wait", "-- dpkg-query -W"} {
		if !strings.Contains(j, want) {
			t.Fatalf("missing %q in %s", want, j)
		}
	}
	if n := strings.Join(pkgUnitArgs("u", "/e", "/o", "/x", pkg.Step{Argv: []string{"x"}, Network: true}), " "); !strings.Contains(n, "LimitCORE=0") {
		t.Fatal("network step without LimitCORE=0")
	}
}

// systemd expands $NAME and ${NAME} in a unit's command line: dpkg-query's format must reach it as "$$".
func TestPkgUnitArgsEscapeDollar(t *testing.T) {
	a := pkgUnitArgs("u", "/e", "/o", "/x", pkg.Step{Argv: []string{"dpkg-query", "-W", "-f=${Package} ${Version}\n"}})
	if got := a[len(a)-1]; got != "-f=$${Package} $${Version}\n" {
		t.Errorf("format = %q", got)
	}
	if a[len(a)-4] != "--" || a[len(a)-3] != "dpkg-query" {
		t.Errorf("argv not after --: %q", a)
	}
}
