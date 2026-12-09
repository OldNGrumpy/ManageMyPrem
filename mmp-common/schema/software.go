// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package schema

import "regexp"

// Installed software in INVENTORY (patch status, step 4; docs/patch-status.md "Installed software"): the Linux
// packages section lists the installed packages (dpkg "install ok installed", or rpm -qa) and the Windows programs
// section the entries of Programs and Features (the machine's Uninstall keys, native and WOW6432Node view). Both are
// optional, so inventories of older clients, which send neither, stay valid. Each list is cut at its cap, in the
// client's sort order, with <section>_truncated true; the client may also cut a list below the cap to keep the
// signed INVENTORY within its 8 MiB envelope limit. <section>_truncated is only allowed next to its list.
const (
	SoftwareMaxPackages  = 10000
	SoftwareMaxPrograms  = 5000
	SoftwareNameBytes    = 256 // a program's DisplayName
	SoftwareVersionBytes = 64  // a program's DisplayVersion
	SoftwarePubBytes     = 128 // a program's Publisher
)

// SoftwareSources are the registry views a program can come from: the native Uninstall key and its WOW6432Node twin
// (32-bit programs on 64-bit Windows). Per-user hives aren't read.
var SoftwareSources = []string{"hklm", "hklm_wow6432"}

// Package and program members as the clients produce them (mmp-client/executor/collect): a package name as dpkg and
// rpm allow (upper case for rpm), a version as the manager prints it ([epoch:]version[-revision]), an architecture
// (amd64, all, x86_64, noarch, ...); a program's texts without control characters, clipped by the client to their
// byte caps, and InstallDate only when it is eight digits (YYYYMMDD as the registry holds it).
var (
	SoftwarePkgName    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._~^-]{0,127}$`)
	SoftwarePkgVersion = regexp.MustCompile(`^[A-Za-z0-9+._:~^-]{1,128}$`)
	SoftwarePkgArch    = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

	swText = func(maxBytes int) strT {
		return strT{re: regexp.MustCompile(`^(?:[^\x00-\x1f\x7f]+)$`), maxBytes: maxBytes}
	}
	swPackage = obj{members: m(
		"name", req(strT{re: SoftwarePkgName}),
		"version", req(strT{re: SoftwarePkgVersion}),
		"arch", req(strT{re: SoftwarePkgArch}),
	)}
	swProgram = obj{members: m(
		"name", req(swText(SoftwareNameBytes)),
		"version", opt(swText(SoftwareVersionBytes)),
		"publisher", opt(swText(SoftwarePubBytes)),
		"install_date", opt(pat(`[0-9]{8}`)),
		"source", req(enum(SoftwareSources...)),
	)}
)

func has(member string) func(map[string]any) bool {
	return func(o map[string]any) bool { _, ok := o[member]; return ok }
}
