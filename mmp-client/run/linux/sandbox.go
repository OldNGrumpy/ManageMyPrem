// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build linux

package linux

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// SandboxMarker starts the line sandbox-run writes to stderr before it exits 97, so the executor can tell its
// refusal from a task that exits 97 itself.
const SandboxMarker = "MMP-SANDBOX-RUN:"

// allowedEnv is the task environment of Common 5.4.3; everything else systemd adds is dropped before exec.
func allowedEnv(k string) bool {
	switch k {
	case "PATH", "LANG", "TMPDIR", "HOME":
		return true
	}
	return strings.HasPrefix(k, "MMP_")
}

// SandboxRun is "mmp-executor sandbox-run --profile unprivileged -- <command>": the effect check of 6.1 (R127,
// R154, R161) in the task's own process, then exec of the command with exactly the task environment. On a failed
// check it writes SandboxMarker and the reason to stderr and exits 97 (E_ISOLATION; the task never runs). Slice 1
// has the unprivileged profile: /, /etc and /usr read-only, NoNewPrivs, no AF_UNIX stream or datagram socket, and a
// UID in systemd's dynamic range. slice 3: the root profile (own user namespace, canary, hidden paths, the
// writable-mount check of R179).
func SandboxRun(args []string) {
	if len(args) < 4 || args[0] != "--profile" || args[1] != "unprivileged" || args[2] != "--" {
		fail("usage: sandbox-run --profile unprivileged -- <command>")
	}
	cmd := args[3:]
	for _, p := range []string{"/", "/etc", "/usr"} {
		if !readOnly(p) {
			fail(p + " is writable")
		}
	}
	if !noNewPrivs() {
		fail("NoNewPrivs not set")
	}
	for _, t := range []int{unix.SOCK_STREAM, unix.SOCK_DGRAM} {
		if fd, err := unix.Socket(unix.AF_UNIX, t, 0); err == nil {
			unix.Close(fd)
			fail("AF_UNIX socket allowed")
		}
	}
	if uid := os.Getuid(); uid < dynMin || uid > dynMax {
		fail(fmt.Sprintf("uid %d outside the dynamic range", uid))
	}
	var env []string
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); allowedEnv(k) {
			env = append(env, kv)
		}
	}
	err := syscall.Exec(cmd[0], cmd, env)
	fail("exec: " + err.Error())
}

func fail(reason string) {
	fmt.Fprintln(os.Stderr, SandboxMarker, reason)
	os.Exit(97)
}

// readOnly: the mount that holds path (the longest mount point prefix in /proc/self/mountinfo) is mounted ro.
func readOnly(path string) bool {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return false
	}
	defer f.Close()
	best, ro := "", false
	s := bufio.NewScanner(f)
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) < 6 {
			continue
		}
		mp, opts := fields[4], fields[5]
		if (path == mp || strings.HasPrefix(path, strings.TrimSuffix(mp, "/")+"/") || mp == "/") && len(mp) >= len(best) {
			best = mp
			ro = false
			for _, o := range strings.Split(opts, ",") {
				ro = ro || o == "ro"
			}
		}
	}
	return best != "" && ro
}

func noNewPrivs() bool {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "NoNewPrivs:"); ok {
			return strings.TrimSpace(v) == "1"
		}
	}
	return false
}
