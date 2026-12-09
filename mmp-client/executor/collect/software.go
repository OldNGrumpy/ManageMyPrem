// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package collect

import (
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"mmp/common/envelope"
	"mmp/common/schema"
)

// Installed software in the INVENTORY (docs/patch-status.md "Installed software"): Linux sends sections.packages
// (dpkg or rpm, software_unix.go), Windows sections.programs (the Uninstall keys, software_windows.go), each with
// <list>_truncated. A list that couldn't be read is left out (never sent empty), so the server keeps what it has
// instead of seeing every package removed. This file holds the platform-neutral parts: parsing the package
// managers' output, cleaning program texts, sorting, de-duplicating and the caps.

// Package is one installed package.
type Package struct{ Name, Version, Arch string }

// Program is one Programs and Features entry.
type Program struct{ Name, Version, Publisher, InstallDate, Source string }

// parseDpkg reads dpkg-query -W -f='${Status}\t${Package}\t${Version}\t${Architecture}\n': only packages whose
// status is "<want> <ok> installed" (half-installed, config-files and the like are not installed).
func parseDpkg(out string) []Package {
	var ps []Package
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(line, "\t")
		if len(f) != 4 {
			continue
		}
		st := strings.Fields(f[0])
		if len(st) != 3 || st[2] != "installed" {
			continue
		}
		ps = append(ps, Package{Name: f[1], Version: f[2], Arch: f[3]})
	}
	return ps
}

// parseRPM reads rpm -qa --qf '%{NAME}\t%{EPOCH}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n': the version as
// [epoch:]version-release (epoch left out when there is none or it is 0, as dnf prints it); gpg-pubkey entries
// (imported signing keys, not packages) are skipped; an arch of (none) becomes none.
func parseRPM(out string) []Package {
	var ps []Package
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(line, "\t")
		if len(f) != 4 || f[0] == "gpg-pubkey" {
			continue
		}
		v := f[2]
		if f[1] != "(none)" && f[1] != "0" && f[1] != "" {
			v = f[1] + ":" + v
		}
		arch := f[3]
		if arch == "(none)" {
			arch = "none"
		}
		ps = append(ps, Package{Name: f[0], Version: v, Arch: arch})
	}
	return ps
}

// packageList turns packages into the section: entries the schema wouldn't accept are dropped (and counted),
// exact duplicates removed, sorted by name, arch, version, cut at schema.SoftwareMaxPackages.
func packageList(ps []Package) (items []any, truncated bool, dropped int) {
	var ok []Package
	for _, p := range ps {
		if !schema.SoftwarePkgName.MatchString(p.Name) || !schema.SoftwarePkgVersion.MatchString(p.Version) || !schema.SoftwarePkgArch.MatchString(p.Arch) {
			dropped++
			continue
		}
		ok = append(ok, p)
	}
	sort.Slice(ok, func(i, j int) bool {
		a, b := ok[i], ok[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Arch != b.Arch {
			return a.Arch < b.Arch
		}
		return a.Version < b.Version
	})
	items = []any{}
	for i, p := range ok {
		if i > 0 && p == ok[i-1] {
			continue
		}
		if len(items) == schema.SoftwareMaxPackages {
			return items, true, dropped
		}
		items = append(items, map[string]any{"name": p.Name, "version": p.Version, "arch": p.Arch})
	}
	return items, false, dropped
}

var controlChars = regexp.MustCompile(`[\x00-\x1f\x7f]+`)

// cleanText makes a registry string fit the schema: control characters become a space, surrounding spaces go,
// and the text is cut at a code point boundary within max bytes. "" when nothing is left.
func cleanText(s string, max int) string {
	s = strings.ToValidUTF8(s, "�")
	s = strings.TrimSpace(controlChars.ReplaceAllString(s, " "))
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return strings.TrimSpace(s[:cut])
}

var (
	dateDigits = regexp.MustCompile(`^[0-9]{8}$`)
	dateDashes = regexp.MustCompile(`^([0-9]{4})-([0-9]{2})-([0-9]{2})$`)
)

// installDate keeps InstallDate as YYYYMMDD (the registry's usual form; YYYY-MM-DD is turned into it); anything
// else is left out.
func installDate(s string) string {
	s = strings.TrimSpace(s)
	if dateDigits.MatchString(s) {
		return s
	}
	if m := dateDashes.FindStringSubmatch(s); m != nil {
		return m[1] + m[2] + m[3]
	}
	return ""
}

// RawProgram is what one Uninstall subkey holds (software_windows.go reads it).
type RawProgram struct {
	DisplayName, DisplayVersion, Publisher, InstallDate, ParentKeyName string
	SystemComponent                                                    bool
	Source                                                             string // hklm or hklm_wow6432
}

// program is the entry Programs and Features would show for r: none for an entry without DisplayName, a system
// component (SystemComponent = 1) or an update of another entry (ParentKeyName).
func program(r RawProgram) (Program, bool) {
	name := cleanText(r.DisplayName, schema.SoftwareNameBytes)
	if name == "" || r.SystemComponent || strings.TrimSpace(r.ParentKeyName) != "" {
		return Program{}, false
	}
	return Program{Name: name, Version: cleanText(r.DisplayVersion, schema.SoftwareVersionBytes),
		Publisher: cleanText(r.Publisher, schema.SoftwarePubBytes), InstallDate: installDate(r.InstallDate), Source: r.Source}, true
}

// programList turns the Uninstall entries into the section: hidden entries dropped, one entry per (name, source,
// version) (the first by publisher), sorted by name, source, version, cut at schema.SoftwareMaxPrograms.
func programList(raw []RawProgram) (items []any, truncated bool) {
	var ps []Program
	for _, r := range raw {
		if p, ok := program(r); ok {
			ps = append(ps, p)
		}
	}
	sort.Slice(ps, func(i, j int) bool {
		a, b := ps[i], ps[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		if a.Publisher != b.Publisher {
			return a.Publisher < b.Publisher
		}
		return a.InstallDate < b.InstallDate
	})
	items = []any{}
	for i, p := range ps {
		if i > 0 && p.Name == ps[i-1].Name && p.Source == ps[i-1].Source && p.Version == ps[i-1].Version {
			continue
		}
		if len(items) == schema.SoftwareMaxPrograms {
			return items, true
		}
		e := map[string]any{"name": p.Name, "source": p.Source}
		if p.Version != "" {
			e["version"] = p.Version
		}
		if p.Publisher != "" {
			e["publisher"] = p.Publisher
		}
		if p.InstallDate != "" {
			e["install_date"] = p.InstallDate
		}
		items = append(items, e)
	}
	return items, false
}

// fitInventory signs the inventory with sign; while the envelope is over the INVENTORY limit and a software list is
// in it, the list is cut to half and marked truncated (the other sections are small and bounded).
func fitInventory(sections map[string]any, sign func(map[string]any) ([]byte, error)) ([]byte, error) {
	for {
		env, err := sign(sections)
		if err != nil || len(env) <= envelope.Limit("INVENTORY") {
			return env, err
		}
		cut := false
		for _, l := range []string{"packages", "programs"} {
			if items, ok := sections[l].([]any); ok && len(items) > 0 {
				sections[l] = items[:len(items)/2]
				sections[l+"_truncated"] = true
				cut = true
			}
		}
		if !cut {
			return env, nil // nothing left to cut: the outbox and server refuse it as before
		}
	}
}
