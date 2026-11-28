// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package confirm

import (
	"bytes"
	"strings"
	"testing"
)

func TestRequire(t *testing.T) {
	for _, c := range []struct {
		in    string
		ok    bool
		shown string
	}{
		{"yes\n", true, ""},
		{"  yes \r\n", true, ""},
		{"yes", true, ""},           // no newline before end of input
		{"\ufeffyes\r\n", true, ""}, // Windows PowerShell 5.1 pipe
		{"\ufeffYES\r\n", false, `"YES"`},
		{"YES\n", false, `"YES"`},
		{"Yes\n", false, `"Yes"`},
		{"y\n", false, `"y"`},
		{"\n", false, `""`},
		{"", false, `""`},
	} {
		var out bytes.Buffer
		code := -1
		run(strings.NewReader(c.in), &out, "mmp-sign", Sign, func(n int) { code = n })
		if !strings.HasPrefix(out.String(), "Type yes to sign: ") {
			t.Errorf("%q: prompt %q", c.in, out.String())
		}
		if c.ok {
			if code != -1 || out.String() != "Type yes to sign: " {
				t.Errorf("%q: accepted input declined (code %d, %q)", c.in, code, out.String())
			}
			continue
		}
		if code != 3 || ExitDeclined != 3 {
			t.Errorf("%q: exit code %d, want 3", c.in, code)
		}
		want := "mmp-sign: not signed: you typed " + c.shown + ", type yes to sign\n"
		if !strings.HasSuffix(out.String(), want) {
			t.Errorf("%q: output %q, want suffix %q", c.in, out.String(), want)
		}
	}
}

func TestConfirmWording(t *testing.T) {
	var out bytes.Buffer
	code := 0
	run(strings.NewReader("no\n"), &out, "mmp-approve", Confirm, func(n int) { code = n })
	if code != 3 || out.String() != "Type yes to confirm: mmp-approve: not confirmed: you typed \"no\", type yes to confirm\n" {
		t.Fatalf("code %d, output %q", code, out.String())
	}
}

func TestRequireWithYesFlag(t *testing.T) {
	Require("mmp-sign", Sign, true) // must neither read stdin nor exit
}
