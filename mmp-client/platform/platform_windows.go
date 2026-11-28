// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build windows

package platform

import (
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"mmp/common/payload"
)

var (
	ntdll                        = windows.NewLazySystemDLL("ntdll.dll")
	procNtQuerySystemInformation = ntdll.NewProc("NtQuerySystemInformation")
)

// Boot is the current boot. The ID is "win-" and the first 32 hex digits of SHA-256(MachineGuid ":" BootId): the
// kernel's boot counter (PrefetchParameters\BootId, Windows 10 and Server 2016 on), which only changes at a boot,
// bound to this installation's machine GUID, so it differs between devices and after a reinstall, and doesn't move
// when the clock is stepped. Common 5.13 names SHA-256(LastBootUpTime, MachineGuid); LastBootUpTime is derived from
// the current clock and moved by a second on WIN11-HOST when W32time stepped the clock (lab, 23 Nov), which would read
// as a reboot (backlog N212). The time comes from SYSTEM_TIMEOFDAY_INFORMATION.BootTime; the executor keeps the first
// value per ID (executor.stableBoot).
func Boot() payload.Boot {
	bt := bootTime()
	guid, counter := "", ""
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE|registry.WOW64_64KEY); err == nil {
		guid, _, _ = k.GetStringValue("MachineGuid")
		k.Close()
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters`, registry.QUERY_VALUE); err == nil {
		if v, _, err := k.GetIntegerValue("BootId"); err == nil {
			counter = fmt.Sprintf("%d", v)
		}
		k.Close()
	}
	if counter == "" {
		counter = fmt.Sprintf("boottime-%d", bt/60)
	}
	return payload.Boot{ID: BootID(guid, counter), Time: bt}
}

func bootTime() int64 {
	var info struct {
		BootTime, CurrentTime, TimeZoneBias int64
		TimeZoneID, Reserved                uint32
		BootTimeBias, SleepTimeBias         uint64
	}
	var n uint32
	r, _, _ := procNtQuerySystemInformation.Call(3, uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info), uintptr(unsafe.Pointer(&n)))
	if r != 0 || info.BootTime == 0 {
		return time.Now().Unix() - int64(windows.DurationSinceBoot()/time.Second)
	}
	// 100 ns intervals since 1601-01-01 UTC.
	return info.BootTime/10_000_000 - 11644473600
}

// OSRelease returns ("windows", "<major>.<minor>.<build>"), e.g. "10.0.26100" for Server 2025, the form TASK
// os[].min_version is compared with (authz.CompareVersions).
func OSRelease() (id, version string) {
	v := windows.RtlGetVersion()
	return "windows", fmt.Sprintf("%d.%d.%d", v.MajorVersion, v.MinorVersion, v.BuildNumber)
}

var tsCache struct {
	sync.Mutex
	at time.Time
	ts payload.TimeSync
}

// TimeSync reports w32time and whether it has a real source (informational, Common 9.1); cached for 5 minutes.
func TimeSync() payload.TimeSync {
	tsCache.Lock()
	defer tsCache.Unlock()
	if time.Since(tsCache.at) < 5*time.Minute {
		return tsCache.ts
	}
	ts := payload.TimeSync{Source: "w32time", Synchronized: false}
	sys32, _ := windows.GetSystemDirectory()
	cmd := exec.Command(sys32+`\w32tm.exe`, "/query", "/status")
	cmd.SysProcAttr = hidden()
	if out, err := cmd.Output(); err == nil {
		for _, l := range strings.Split(string(out), "\n") {
			k, v, ok := strings.Cut(l, ":")
			if ok && strings.TrimSpace(k) == "Source" {
				v = strings.TrimSpace(v)
				ts.Synchronized = v != "" && !strings.Contains(v, "Local CMOS Clock") && !strings.Contains(v, "Free-running")
			}
		}
	}
	tsCache.at, tsCache.ts = time.Now(), ts
	return ts
}
