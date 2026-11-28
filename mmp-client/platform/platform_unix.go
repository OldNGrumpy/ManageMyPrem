// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows

package platform

import (
	"bufio"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"mmp/common/payload"
)

// Boot is the current boot: the kernel boot ID and the boot time (UTC Unix seconds).
func Boot() payload.Boot {
	b, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	id := strings.TrimSpace(string(b))
	if id == "" {
		id = "unknown"
	}
	return payload.Boot{ID: id, Time: bootTime()}
}

func bootTime() int64 {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return 0
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		if v, ok := strings.CutPrefix(s.Text(), "btime "); ok {
			n, _ := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			return n
		}
	}
	return 0
}

// OSRelease returns ID and VERSION_ID from /etc/os-release (e.g. "ubuntu", "24.04").
func OSRelease() (id, version string) {
	b, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return "", ""
	}
	for _, l := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			id = v
		case "VERSION_ID":
			version = v
		}
	}
	return id, version
}

// TimeSync reports the time sync service and whether it says it's synchronized (informational, Common 9.1).
func TimeSync() payload.TimeSync {
	out, err := exec.Command("timedatectl", "show", "-p", "NTPSynchronized", "--value").Output()
	if err != nil {
		return payload.TimeSync{Source: "unknown", Synchronized: false}
	}
	src := "systemd-timesyncd"
	if _, err := os.Stat("/run/chrony"); err == nil {
		src = "chrony"
	}
	return payload.TimeSync{Source: src, Synchronized: strings.TrimSpace(string(out)) == "yes"}
}
