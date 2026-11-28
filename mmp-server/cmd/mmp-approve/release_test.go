// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package main

import (
	"os/exec"
	"strings"
	"testing"
)

// The software test authenticator never reaches a release build: without the tag mmptest, neither mmp-approve nor
// any other command depends on mmp/common/testauthn (on Linux, Windows, with and without the fido2 tag).
func TestReleaseBuildHasNoTestAuthenticator(t *testing.T) {
	for _, c := range []struct{ goos, tags string }{{"linux", ""}, {"windows", ""}, {"linux", "fido2"}} {
		args := []string{"list", "-deps"}
		if c.tags != "" {
			args = append(args, "-tags", c.tags)
		}
		args = append(args, "mmp/server/cmd/...")
		cmd := exec.Command("go", args...)
		cmd.Env = append(cmd.Environ(), "GOOS="+c.goos, "CGO_ENABLED=0")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("go list (%s %s): %v\n%s", c.goos, c.tags, err, out)
		}
		if strings.Contains(string(out), "mmp/common/testauthn") {
			t.Fatalf("a release build (%s, tags %q) links mmp/common/testauthn", c.goos, c.tags)
		}
	}
	out, err := exec.Command("go", "list", "-deps", "-tags", "mmptest", "mmp/server/cmd/mmp-approve").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "mmp/common/testauthn") {
		t.Fatalf("the mmptest build should link the soft backend: %v", err)
	}
}
