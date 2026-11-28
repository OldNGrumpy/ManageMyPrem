// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package repos reads the package repository configuration (LLD Client 7.1, 7.4): apt one-line and deb822 sources,
// dnf/yum and zypper .repo files and zypper services, for mmp-egress's repo allowlist and the executor's repo
// freshness. From the PoC (PoC-LinuxEgress/src/repos.go).
package repos

import (
	"bufio"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Hosts with variables in them can't be known and are skipped; mirrorlist, metalink and mirror+ sources are reported
// (W_REPO_POLICY) and allowed only through egress_rules.mirror_domains. Only enabled repos count.

// Host is one host the egress allowlist derives from the repo configuration.
type Host struct {
	Host    string `json:"host"`
	Scheme  string `json:"scheme"` // http or https
	Source  string `json:"source"` // file
	Kind    string `json:"kind"`   // baseurl, mirrorlist, metalink, apt, mirror+, service
	Enabled bool   `json:"enabled"`
	Repo    string `json:"repo"`    // the repo ID ([section] of a .repo file; the file name for apt)
	URL     string `json:"url"`     // the URL as configured
	Options string `json:"options"` // apt: the [options] of a one-line entry; deb822: Check-Valid-Until etc. as "key=value"
}

var varRe = regexp.MustCompile(`\$\{?[A-Za-z_][A-Za-z0-9_]*\}?`)

// HostOf is the normalized host and scheme of a repo URL ("" when it has variables in the host or isn't http(s)).
func HostOf(raw string) (string, string, bool) { return hostOf(raw) }

func hostOf(raw string) (host, scheme string, ok bool) {
	raw = strings.TrimSpace(raw)
	raw = strings.TrimPrefix(raw, "mirror+")
	raw = strings.TrimPrefix(raw, "tor+")
	// Variables in the host part would make it unknowable; in paths they don't matter.
	u, err := url.Parse(varRe.ReplaceAllString(raw, "X"))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", "", false
	}
	return normHost(u.Hostname()), u.Scheme, true
}

func normHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(h), ".")
}

// Collect reads the repo configuration under root ("" = /).
func Collect(root string) []Host {
	var out []Host
	add := func(raw, src, kind string, enabled bool, repo, opts string) {
		if h, s, ok := hostOf(raw); ok {
			out = append(out, Host{Host: h, Scheme: s, Source: src, Kind: kind, Enabled: enabled, Repo: repo, URL: raw, Options: opts})
		}
	}
	// apt one-line format
	files, _ := filepath.Glob(root + "/etc/apt/sources.list.d/*.list")
	files = append([]string{root + "/etc/apt/sources.list"}, files...)
	for _, f := range files {
		forLines(f, func(line string) {
			fields := strings.Fields(line)
			if len(fields) < 2 || (fields[0] != "deb" && fields[0] != "deb-src") {
				return
			}
			i := 1
			opts := ""
			if strings.HasPrefix(fields[1], "[") {
				start := 1
				for i < len(fields) && !strings.HasSuffix(fields[i], "]") {
					i++
				}
				opts = strings.Trim(strings.Join(fields[start:min(i+1, len(fields))], " "), "[]")
				i++
			}
			if i < len(fields) {
				kind := "apt"
				if strings.HasPrefix(fields[i], "mirror+") {
					kind = "mirror+"
				}
				add(fields[i], f, kind, true, filepath.Base(f), opts)
			}
		})
	}
	// apt deb822
	files, _ = filepath.Glob(root + "/etc/apt/sources.list.d/*.sources")
	for _, f := range files {
		enabled := true
		var uris []string
		opts := ""
		flush := func() {
			for _, u := range uris {
				kind := "apt"
				if strings.HasPrefix(u, "mirror+") {
					kind = "mirror+"
				}
				add(u, f, kind, enabled, filepath.Base(f), opts)
			}
			uris, enabled, opts = nil, true, ""
		}
		forRawLines(f, func(line string) {
			t := strings.TrimSpace(line)
			if t == "" {
				flush()
				return
			}
			if strings.HasPrefix(t, "#") {
				return
			}
			k, v, ok := strings.Cut(t, ":")
			if !ok {
				return
			}
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "uris":
				uris = append(uris, strings.Fields(v)...)
			case "enabled":
				enabled = strings.TrimSpace(strings.ToLower(v)) != "no"
			case "check-valid-until":
				opts = strings.TrimSpace(opts + " check-valid-until=" + strings.TrimSpace(strings.ToLower(v)))
			}
		})
		flush()
	}
	// dnf/yum and zypper ini files
	for _, pattern := range []string{root + "/etc/yum.repos.d/*.repo", root + "/etc/zypp/repos.d/*.repo", root + "/etc/zypp/services.d/*.service"} {
		files, _ = filepath.Glob(pattern)
		for _, f := range files {
			parseIni(f, func(section string, kv map[string][]string) {
				enabled := true
				if e, ok := kv["enabled"]; ok && len(e) > 0 {
					enabled = e[0] == "1" || strings.EqualFold(e[0], "true") || strings.EqualFold(e[0], "yes")
				}
				for _, k := range []string{"baseurl", "mirrorlist", "metalink", "url"} {
					for _, v := range kv[k] {
						kind := k
						if k == "url" {
							kind = "service"
						}
						add(v, f, kind, enabled, section, "")
					}
				}
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

func forLines(path string, fn func(string)) {
	forRawLines(path, func(l string) {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			return
		}
		fn(l)
	})
}

func forRawLines(path string, fn func(string)) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		fn(sc.Text())
	}
}

// parseIni calls fn for each [section] with its keys (values may continue on
// indented lines, as in yum's multi-line baseurl).
func parseIni(path string, fn func(string, map[string][]string)) {
	section := ""
	kv := map[string][]string{}
	last := ""
	flush := func() {
		if section != "" {
			fn(section, kv)
		}
		kv = map[string][]string{}
	}
	forRawLines(path, func(line string) {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") {
			return
		}
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			flush()
			section = t[1 : len(t)-1]
			return
		}
		if (line[0] == ' ' || line[0] == '\t') && last != "" {
			kv[last] = append(kv[last], strings.Fields(t)...)
			return
		}
		k, v, ok := strings.Cut(t, "=")
		if !ok {
			return
		}
		last = strings.ToLower(strings.TrimSpace(k))
		kv[last] = append(kv[last], strings.Fields(strings.TrimSpace(v))...)
	})
	flush()
}
