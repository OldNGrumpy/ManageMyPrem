// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows

package collect

import (
	"bufio"
	"log"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"

	"mmp/client/platform"
	"mmp/common/payload"
)

// DefaultServices are the MMP units (LLD Client 8.2: SETTINGS.reboot.required_services comes with slice 6).
var DefaultServices = []string{"mmp-agent", "mmp-executor"}

// healthSample is the Linux part of health.collect (LLD Client 8.2): load × 100, memory, the root file system,
// service states from systemctl, time sync.
func healthSample(services []string) payload.Health {
	h := payload.Health{Disks: []payload.Disk{}, Services: []payload.ServiceActive{}, TimeSync: platform.TimeSync()}
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		f := strings.Fields(string(b))
		if len(f) >= 3 {
			h.Load = &payload.Load{X100_1m: x100(f[0]), X100_5m: x100(f[1]), X100_15m: x100(f[2])}
		}
	}
	if h.Load == nil {
		h.Load = &payload.Load{}
	}
	if f, err := os.Open("/proc/meminfo"); err == nil {
		s := bufio.NewScanner(f)
		for s.Scan() {
			k, v, _ := strings.Cut(s.Text(), ":")
			n, _ := strconv.ParseInt(strings.TrimSuffix(strings.TrimSpace(v), " kB"), 10, 64)
			switch k {
			case "MemTotal":
				h.Memory.TotalBytes = n << 10
			case "MemAvailable":
				h.Memory.AvailableBytes = n << 10
			}
		}
		f.Close()
	}
	h.Memory.AvailableBytes = min(h.Memory.AvailableBytes, h.Memory.TotalBytes)
	var st syscall.Statfs_t
	if syscall.Statfs("/", &st) == nil {
		total, free := int64(st.Blocks)*int64(st.Bsize), int64(st.Bavail)*int64(st.Bsize)
		h.Disks = append(h.Disks, payload.Disk{Mount: "/", TotalBytes: total, FreeBytes: min(free, total)})
	}
	h.Services = ServiceStates(services)
	return h
}

// ServiceStates reports whether each named unit is active (systemctl is-active).
func ServiceStates(names []string) []payload.ServiceActive {
	out := []payload.ServiceActive{}
	for _, name := range names {
		err := exec.Command("systemctl", "is-active", "--quiet", name).Run()
		out = append(out, payload.ServiceActive{Name: name, Active: err == nil})
	}
	return out
}

// x100 turns "0.42" into 42 without floats (Common 3).
func x100(s string) int64 {
	whole, frac, _ := strings.Cut(s, ".")
	w, _ := strconv.ParseInt(whole, 10, 64)
	frac = (frac + "00")[:2]
	f, _ := strconv.ParseInt(frac, 10, 64)
	return w*100 + f
}

// inventorySections is the Linux minimum: os (os-release ID and version, kernel release), reboot_pending and the
// installed packages.
func inventorySections(lg *log.Logger) map[string]any {
	id, ver := platform.OSRelease()
	kernel, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	sources := []any{}
	if _, err := os.Stat("/var/run/reboot-required"); err == nil { // Debian/Ubuntu (8.6)
		sources = append(sources, "reboot-required")
	}
	sec := map[string]any{"os": map[string]any{"family": "linux", "id": id, "version": ver, "kernel": strings.TrimSpace(string(kernel))},
		"reboot_pending": map[string]any{"pending": len(sources) > 0, "sources": sources}}
	packagesSection(sec, lg) // installed packages (software_unix.go)
	return sec
}
