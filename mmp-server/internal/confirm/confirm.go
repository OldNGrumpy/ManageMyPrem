// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package confirm is the one interactive confirmation every MMP tool uses (mmp-sign, mmp-approve). The prompt is
// always "Type yes to <action>:" and only the exact lowercase "yes" (after trimming) is accepted, the same word as
// the --yes flag. Anything else declines: the tool prints what was typed and exits with ExitDeclined, so scripts
// can tell "the operator said no, nothing happened" from a failure (exit 1).
package confirm

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
)

// ExitDeclined is the exit code of a declined confirmation: nothing was signed, submitted or imported.
const ExitDeclined = 3

// Action words for the prompt.
const (
	Sign    = "sign"
	Confirm = "confirm"
)

// Ask prints "Type yes to <action>: " to out, reads one line from in and reports the trimmed input and whether it
// is exactly "yes" (after trimming white space and a leading byte order mark). End of input counts as an empty
// answer.
func Ask(in io.Reader, out io.Writer, action string) (string, bool) {
	fmt.Fprintf(out, "Type yes to %s: ", action)
	l, _ := bufio.NewReader(in).ReadString('\n')
	// A byte order mark is an encoding artifact, not input: Windows PowerShell 5.1 puts one in front of text piped
	// to a native program ('yes' | mmp-sign ...).
	got := strings.TrimSpace(strings.TrimPrefix(l, "\ufeff"))
	return got, got == "yes"
}

// Declined is the message for a declined confirmation, e.g. `not signed: you typed "YES", type yes to sign`.
func Declined(action, got string) string {
	past := "not signed"
	if action != Sign {
		past = "not confirmed"
	}
	return fmt.Sprintf("%s: you typed %q, type yes to %s", past, got, action)
}

// run asks and, on anything but "yes", prints "<tool>: <Declined>" and calls exit(ExitDeclined).
func run(in io.Reader, out io.Writer, tool, action string, exit func(int)) {
	got, ok := Ask(in, out, action)
	if ok {
		return
	}
	fmt.Fprintf(out, "%s: %s\n", tool, Declined(action, got))
	exit(ExitDeclined)
}

// Require asks on stdin/stderr unless yes (the --yes flag) is set; a decline exits the process with ExitDeclined.
func Require(tool, action string, yes bool) {
	if yes {
		return
	}
	run(os.Stdin, os.Stderr, tool, action, os.Exit)
}
