// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows

package collect

import (
	"fmt"
	"testing"
)

func TestPackagesSection(t *testing.T) {
	oldRun, oldDpkg := runQuery, hasDpkg
	defer func() { runQuery, hasDpkg = oldRun, oldDpkg }()
	hasDpkg = func() bool { return true }
	var argv []string
	runQuery = func(name string, args ...string) (string, error) { argv = append([]string{name}, args...); return dpkgFixture, nil }
	sec := map[string]any{}
	packagesSection(sec, nil)
	if len(sec["packages"].([]any)) != 5 || sec["packages_truncated"] != false {
		t.Fatalf("%v", sec)
	}
	// The format goes to dpkg-query as one argument, never through a shell or systemd-run.
	if argv[0] != "dpkg-query" || argv[2] != "-f=${Status}\t${Package}\t${Version}\t${Architecture}\n" {
		t.Fatalf("argv %q", argv)
	}
	for _, out := range []string{"", "deinstall ok config-files\tx\t1\tamd64\n"} { // nothing installed listed: left out
		runQuery = func(string, ...string) (string, error) { return out, nil }
		sec = map[string]any{}
		packagesSection(sec, nil)
		if _, has := sec["packages"]; has {
			t.Fatalf("empty list sent: %v", sec)
		}
	}
	runQuery = func(string, ...string) (string, error) { return "", fmt.Errorf("exit status 2") }
	sec = map[string]any{}
	packagesSection(sec, nil)
	if len(sec) != 0 {
		t.Fatalf("failed query sent: %v", sec)
	}
}
