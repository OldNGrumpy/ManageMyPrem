// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build windows

package collect

import (
	"fmt"
	"log"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"mmp/client/internal/winole"
	"mmp/client/platform"
	"mmp/common/payload"
)

// DefaultServices are the MMP services (LLD Client 8.2: SETTINGS.reboot.required_services comes with slice 6).
var DefaultServices = []string{"MMPAgent", "MMPExecutor"}

var (
	kernel32                 = windows.NewLazySystemDLL("kernel32.dll")
	procGlobalMemoryStatusEx = kernel32.NewProc("GlobalMemoryStatusEx")
	procGetSystemTimes       = kernel32.NewProc("GetSystemTimes")
)

func systemTimes() (idle, kernel, user uint64, ok bool) {
	var i, k, u windows.Filetime
	r, _, _ := procGetSystemTimes.Call(uintptr(unsafe.Pointer(&i)), uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(&u)))
	ft := func(f windows.Filetime) uint64 { return uint64(f.HighDateTime)<<32 | uint64(f.LowDateTime) }
	return ft(i), ft(k), ft(u), r != 0
}

// healthSample is the Windows part of health.collect (LLD Client 8.2): cpu_percent over one second, memory, fixed
// volumes, service states from the SCM, time sync.
func healthSample(services []string) payload.Health {
	h := payload.Health{Disks: []payload.Disk{}, Services: []payload.ServiceActive{}, TimeSync: platform.TimeSync()}
	cpu := int64(0)
	if i1, k1, u1, ok := systemTimes(); ok {
		time.Sleep(time.Second)
		if i2, k2, u2, ok := systemTimes(); ok {
			busy, total := (k2-k1)+(u2-u1)-(i2-i1), (k2-k1)+(u2-u1) // kernel time includes idle
			if total > 0 {
				cpu = int64(busy * 100 / total)
			}
		}
	}
	cpu = min(max(cpu, 0), 100)
	h.CPUPercent = &cpu
	var ms struct {
		Length, MemoryLoad                                 uint32
		TotalPhys, AvailPhys, TotalPageFile, AvailPageFile uint64
		TotalVirtual, AvailVirtual, AvailExtendedVirtual   uint64
	}
	ms.Length = uint32(unsafe.Sizeof(ms))
	if r, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&ms))); r != 0 {
		h.Memory = payload.Memory{TotalBytes: int64(ms.TotalPhys), AvailableBytes: int64(min(ms.AvailPhys, ms.TotalPhys))}
	}
	drives, _ := windows.GetLogicalDrives()
	for i := 0; i < 26 && len(h.Disks) < 64; i++ {
		if drives&(1<<i) == 0 {
			continue
		}
		root := fmt.Sprintf("%c:\\", 'A'+i)
		p, _ := windows.UTF16PtrFromString(root)
		if windows.GetDriveType(p) != windows.DRIVE_FIXED {
			continue
		}
		var free, total, totalFree uint64
		if windows.GetDiskFreeSpaceEx(p, &free, &total, &totalFree) == nil {
			h.Disks = append(h.Disks, payload.Disk{Mount: root[:2], TotalBytes: int64(total), FreeBytes: int64(min(free, total))})
		}
	}
	h.Services = ServiceStates(services)
	return h
}

// ServiceStates reports whether each named service is running (SCM).
func ServiceStates(names []string) []payload.ServiceActive {
	out := []payload.ServiceActive{}
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		for _, n := range names {
			out = append(out, payload.ServiceActive{Name: n, Active: false})
		}
		return out
	}
	defer windows.CloseServiceHandle(m)
	for _, n := range names {
		active := false
		p, _ := windows.UTF16PtrFromString(n)
		if s, err := windows.OpenService(m, p, windows.SERVICE_QUERY_STATUS); err == nil {
			var st windows.SERVICE_STATUS
			if windows.QueryServiceStatus(s, &st) == nil {
				active = st.CurrentState == windows.SERVICE_RUNNING
			}
			windows.CloseServiceHandle(s)
		}
		out = append(out, payload.ServiceActive{Name: n, Active: active})
	}
	return out
}

var reKB = regexp.MustCompile(`^KB[0-9]{6,8}$`)

// qfe lists installed hotfixes from WMI Win32_QuickFixEngineering (Common 5.13 updates.qfe), on a COM thread of
// its own.
func qfe() ([]string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := winole.Init(); err != nil {
		return nil, err
	}
	defer winole.Uninit()
	loc, err := winole.Create("WbemScripting.SWbemLocator")
	if err != nil {
		return nil, err
	}
	defer loc.Release()
	v, err := loc.Call("ConnectServer", ".", `root\cimv2`)
	if err != nil {
		return nil, err
	}
	svc, ok := v.(*winole.Dispatch)
	if !ok {
		return nil, fmt.Errorf("qfe: ConnectServer returned %T", v)
	}
	defer svc.Release()
	v, err = svc.Call("ExecQuery", "SELECT HotFixID FROM Win32_QuickFixEngineering")
	if err != nil {
		return nil, err
	}
	set, ok := v.(*winole.Dispatch)
	if !ok {
		return nil, fmt.Errorf("qfe: ExecQuery returned %T", v)
	}
	defer set.Release()
	n, err := set.Get("Count")
	if err != nil {
		return nil, err
	}
	count, _ := n.(int64)
	seen := map[string]bool{}
	for i := int64(0); i < count && i < 2000; i++ {
		v, err := set.Call("ItemIndex", int(i))
		if err != nil {
			return nil, err
		}
		item, ok := v.(*winole.Dispatch)
		if !ok {
			continue
		}
		id, _ := item.Get("HotFixID")
		item.Release()
		if s, _ := id.(string); reKB.MatchString(strings.ToUpper(s)) {
			seen[strings.ToUpper(s)] = true
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out, nil
}

// inventorySections is the Windows minimum (LLD Client 8.1): os with build {major, minor, build, ubr}, edition and
// display_version from the registry; updates.qfe from WMI; programs from the Uninstall keys. update_source and the
// WUA history come with slice 6.
func inventorySections(lg *log.Logger) map[string]any {
	v := windows.RtlGetVersion()
	osec := map[string]any{"family": "windows", "build": map[string]any{"major": int64(v.MajorVersion), "minor": int64(v.MinorVersion),
		"build": int64(v.BuildNumber), "ubr": int64(0)}}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE); err == nil {
		if ubr, _, err := k.GetIntegerValue("UBR"); err == nil {
			osec["build"].(map[string]any)["ubr"] = int64(ubr)
		}
		for name, key := range map[string]string{"edition": "EditionID", "display_version": "DisplayVersion", "product_name": "ProductName"} {
			if s, _, err := k.GetStringValue(key); err == nil && s != "" {
				osec[name] = s
			}
		}
		k.Close()
	}
	sources := []any{} // 8.6 registry sources (ISystemInformation needs COM: the wua helper reads it)
	for name, p := range map[string]string{"cbs_reboot_pending": `SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`,
		"wu_reboot_required": `SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`} {
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, p, registry.QUERY_VALUE); err == nil {
			k.Close()
			sources = append(sources, name)
		}
	}
	sec := map[string]any{"os": osec, "reboot_pending": map[string]any{"pending": len(sources) > 0, "sources": sources}}
	if kbs, err := qfe(); err == nil {
		sec["updates"] = map[string]any{"qfe": kbs}
	} else if lg != nil {
		lg.Printf("inventory: qfe: %v", err)
	}
	programsSection(sec, lg) // installed programs (software_windows.go)
	return sec
}
