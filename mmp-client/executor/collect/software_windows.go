// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build windows

package collect

import (
	"log"
	"runtime"

	"golang.org/x/sys/windows/registry"
)

const uninstallKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`

// uninstallViews are the registry views read: the native Uninstall key (hklm) and, on 64-bit Windows, its
// WOW6432Node twin through the 32-bit view (hklm_wow6432). Per-user hives (HKCU, HKU\<sid>) aren't read: the
// executor runs as LocalSystem, whose HKCU is not a user's.
func uninstallViews() []struct {
	source string
	access uint32
} {
	views := []struct {
		source string
		access uint32
	}{{"hklm", registry.WOW64_64KEY}}
	if runtime.GOARCH == "386" { // a 32-bit build: read the key as it is, no second view
		views[0].access = 0
		return views
	}
	return append(views, struct {
		source string
		access uint32
	}{"hklm_wow6432", registry.WOW64_32KEY})
}

// readUninstall reads the entries of one view; ok false when the key can't be opened or listed.
func readUninstall(source string, access uint32) ([]RawProgram, bool) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, uninstallKey, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE|access)
	if err != nil {
		return nil, false
	}
	defer k.Close()
	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return nil, false
	}
	var out []RawProgram
	for _, n := range names {
		sk, err := registry.OpenKey(k, n, registry.QUERY_VALUE|access)
		if err != nil {
			continue
		}
		r := RawProgram{Source: source}
		r.DisplayName, _, _ = sk.GetStringValue("DisplayName")
		r.DisplayVersion, _, _ = sk.GetStringValue("DisplayVersion")
		r.Publisher, _, _ = sk.GetStringValue("Publisher")
		r.InstallDate, _, _ = sk.GetStringValue("InstallDate")
		r.ParentKeyName, _, _ = sk.GetStringValue("ParentKeyName")
		if v, _, err := sk.GetIntegerValue("SystemComponent"); err == nil && v == 1 {
			r.SystemComponent = true
		}
		sk.Close()
		out = append(out, r)
	}
	return out, true
}

// programsSection adds programs and programs_truncated to sections. When the native key can't be read, or nothing
// is listed, the section is left out (the server keeps the stored list).
func programsSection(sections map[string]any, lg *log.Logger) {
	var raw []RawProgram
	for i, v := range uninstallViews() {
		r, ok := readUninstall(v.source, v.access)
		if !ok {
			if i == 0 {
				if lg != nil {
					lg.Printf("inventory: programs: the Uninstall key can't be read")
				}
				return
			}
			continue // no WOW6432Node view: nothing 32-bit installed
		}
		raw = append(raw, r...)
	}
	items, truncated := programList(raw)
	if len(items) == 0 {
		return
	}
	sections["programs"], sections["programs_truncated"] = items, truncated
}
