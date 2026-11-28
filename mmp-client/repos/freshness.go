// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package repos

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"mmp/common/payload"
)

// Repo freshness (LLD Client 7.4, R132), from the PoC (PoC-LinuxEgress/src/repofresh.go): the content time of each
// repo's last refresh, from the package manager's cache. dnf and zypper: <revision> of repomd.xml when it is a Unix
// time, else its newest <timestamp>; signed when repomd.xml.asc sits next to it. apt: the InRelease Date (signed).
// RPM repos are classed update/static/unknown by ID; an update repo older than rpm_update_max_age_s (default 30 days)
// is refused for package tasks, and an unsigned one too when require_signed_metadata is set.
// apt suites (N271): no global Acquire::Max-ValidTime, because Ubuntu's release pocket keeps its release Date for
// good. The suite of each InRelease decides the class: *-updates and *-security are update suites, refused when
// their signed Date is older than max_metadata_age_s (default 14 days); the release pocket (no "-") is static, its
// age reported only; anything else is unknown. update_repos/static_repos match the list ID or the suite first.
// Valid-Until stays apt's own check; a source with check-valid-until=no is refused unless its host is in
// allow_check_valid_until_off.

var (
	reRevision  = regexp.MustCompile(`<revision>\s*([0-9.]+)\s*</revision>`)
	reTimestamp = regexp.MustCompile(`<timestamp>\s*([0-9]+)\s*</timestamp>`)
	reHashTail  = regexp.MustCompile(`-[0-9a-f]{16}$`)
	// DefaultUpdate and DefaultStatic are the class patterns of 7.4 (to verify per distro).
	DefaultUpdate = []string{"*baseos*", "*appstream*", "*codeready*", "crb", "epel", "*update*", "*backports*", "*:sle-product-*"}
	DefaultStatic = []string{"*pool*", "*-source*", "*-debug*", "*media*"}
)

// DefaultRPMMaxAge is freshness.rpm_update_max_age_s's default (30 days); DefaultAptMaxAge is
// freshness.max_metadata_age_s's (14 days).
const (
	DefaultRPMMaxAge = 30 * 86400
	DefaultAptMaxAge = 14 * 86400
)

// Repo is one INVENTORY repos entry (Common 5.13, N67).
type Repo struct {
	ID             string   `json:"id"`
	Manager        string   `json:"manager"`
	URL            string   `json:"url"`
	Revision       int64    `json:"revision"`
	RevisionSource string   `json:"revision_source"`
	Signed         bool     `json:"signed_metadata"`
	Class          string   `json:"class"`
	AgeS           int64    `json:"age_s"`
	Flags          []string `json:"freshness_flags,omitempty"`
}

// Refused is a repo package tasks may not use (E_REPO_STALE): reason stale, unsigned or valid_until_off.
type Refused struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

// Freshness reads the repos under root ("" = /) and decides which are refused under f (nil: defaults).
func Freshness(root string, f *payload.Freshness, now int64) ([]Repo, []Refused) {
	upd, sta := DefaultUpdate, DefaultStatic
	limit := int64(DefaultRPMMaxAge)
	aptLimit := int64(DefaultAptMaxAge)
	requireSigned := false
	var userUpd, userSta, allowOff []string
	if f != nil {
		userUpd, userSta, allowOff = f.UpdateRepos, f.StaticRepos, f.AllowCheckValidUntilOff
		upd = append(append([]string{}, f.UpdateRepos...), upd...)
		sta = append(append([]string{}, f.StaticRepos...), sta...)
		if f.RPMUpdateMaxAgeS != nil {
			limit = *f.RPMUpdateMaxAgeS
		}
		if f.MaxMetadataAgeS != nil {
			aptLimit = *f.MaxMetadataAgeS
		}
		if f.RequireSignedMetadata != nil {
			requireSigned = *f.RequireSignedMetadata
		}
	}
	urls := map[string]string{}
	var offHosts []string
	for _, h := range Collect(root) {
		if h.Enabled && urls[h.Repo] == "" {
			urls[h.Repo] = h.URL
		}
		if h.Enabled && h.Kind == "apt" && strings.Contains(strings.ToLower(h.Options), "check-valid-until=no") {
			offHosts = append(offHosts, h.Host)
		}
	}
	var out []Repo
	scan := func(glob, manager string, idOf func(string) string) {
		files, _ := filepath.Glob(root + glob)
		for _, file := range files {
			b, err := os.ReadFile(file)
			if err != nil {
				continue
			}
			r := Repo{ID: idOf(filepath.Base(filepath.Dir(filepath.Dir(file)))), Manager: manager}
			r.Revision, r.RevisionSource = contentTime(b)
			_, err = os.Stat(file + ".asc")
			r.Signed = err == nil
			r.URL = urls[r.ID]
			out = append(out, r)
		}
	}
	scan("/var/cache/zypp/raw/*/repodata/repomd.xml", "zypper", func(s string) string { return s })
	scan("/var/cache/dnf/*/repodata/repomd.xml", "dnf", func(s string) string { return reHashTail.ReplaceAllString(s, "") })
	// apt: InRelease files, signed by construction; the Date is the content time.
	aptHost := map[string]string{}
	files, _ := filepath.Glob(root + "/var/lib/apt/lists/*_InRelease")
	for _, file := range files {
		b, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		name := strings.TrimSuffix(filepath.Base(file), "_InRelease")
		r := Repo{ID: name, Manager: "apt", URL: strings.ReplaceAll(name, "_", "/"), RevisionSource: "date", Signed: true}
		for _, line := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(line, "Date:"); ok {
				if t, err := time.Parse(time.RFC1123, strings.TrimSpace(strings.Replace(v, "UTC", "GMT", 1))); err == nil {
					r.Revision = t.Unix()
				}
			}
			if strings.HasPrefix(line, "Valid-Until:") {
				r.Flags = append(r.Flags, "valid_until")
			}
			if strings.HasPrefix(line, "-----BEGIN PGP SIGNATURE") {
				break
			}
		}
		host := strings.SplitN(name, "_", 2)[0]
		aptHost[name] = host
		for _, h := range offHosts {
			if h == host {
				r.Flags = append(r.Flags, "check_valid_until_off")
			}
		}
		out = append(out, r)
	}
	var refused []Refused
	for i := range out {
		r := &out[i]
		if r.URL == "" {
			r.URL = r.ID
		}
		if r.Revision > 0 && now > r.Revision {
			r.AgeS = now - r.Revision
		}
		if r.Manager == "apt" {
			r.Class = aptClass(r.ID, userUpd, userSta)
			switch {
			case slices.Contains(r.Flags, "check_valid_until_off") && !slices.Contains(allowOff, aptHost[r.ID]):
				refused = append(refused, Refused{r.ID, "valid_until_off"})
			case r.Class == "update" && r.Revision > 0 && r.AgeS > aptLimit:
				refused = append(refused, Refused{r.ID, "stale"})
			}
			continue
		}
		r.Class = classify(r.ID, upd, sta)
		if r.Class != "update" {
			continue
		}
		switch {
		case !r.Signed && requireSigned:
			refused = append(refused, Refused{r.ID, "unsigned"})
		case r.Revision > 0 && r.AgeS > limit:
			refused = append(refused, Refused{r.ID, "stale"})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Manager+out[i].ID < out[j].Manager+out[j].ID })
	return out, refused
}

func contentTime(b []byte) (int64, string) {
	if m := reRevision.FindSubmatch(b); m != nil {
		if v, _ := strconv.ParseInt(string(m[1]), 10, 64); v >= 1e9 {
			return v, "revision"
		}
	}
	var t int64
	for _, m := range reTimestamp.FindAllSubmatch(b, -1) {
		if v, _ := strconv.ParseInt(string(m[1]), 10, 64); v > t {
			t = v
		}
	}
	return t, "timestamp"
}

// aptClass classes an apt list (ID host_path_dists_<suite>) by its suite (N271).
func aptClass(id string, upd, sta []string) string {
	suite := id
	if i := strings.LastIndex(id, "_dists_"); i >= 0 {
		suite = strings.ReplaceAll(id[i+len("_dists_"):], "_", "/")
	}
	l, ls := strings.ToLower(id), strings.ToLower(suite)
	switch {
	case matchAny(l, upd) || matchAny(ls, upd):
		return "update"
	case matchAny(l, sta) || matchAny(ls, sta):
		return "static"
	case strings.HasSuffix(ls, "-updates") || strings.HasSuffix(ls, "-security") || strings.HasSuffix(ls, "/updates"):
		return "update"
	case !strings.ContainsAny(ls, "-/"):
		return "static"
	}
	return "unknown"
}

func classify(id string, upd, sta []string) string {
	l := strings.ToLower(id)
	if matchAny(l, upd) {
		return "update"
	}
	if matchAny(l, sta) {
		return "static"
	}
	return "unknown"
}

func matchAny(s string, pats []string) bool {
	for _, p := range pats {
		p = strings.ToLower(strings.TrimSpace(p))
		pre, suf := strings.HasPrefix(p, "*"), strings.HasSuffix(p, "*")
		core := strings.Trim(p, "*")
		switch {
		case core == "":
		case pre && suf && strings.Contains(s, core),
			pre && !suf && strings.HasSuffix(s, core),
			!pre && suf && strings.HasPrefix(s, core),
			!pre && !suf && s == core:
			return true
		}
	}
	return false
}
