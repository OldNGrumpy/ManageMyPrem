// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package repos

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mmp/common/payload"
)

func write(t *testing.T, root, p, s string) {
	os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755)
	if err := os.WriteFile(filepath.Join(root, p), []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

// LLD Client 7.1, 7.4 (R132): repo hosts from the configuration; content age, signature and class per repo; stale or
// (with require_signed_metadata) unsigned update repos refused.
func TestCollectAndFreshness(t *testing.T) {
	root := t.TempDir()
	now := int64(1_800_000_000)
	write(t, root, "etc/apt/sources.list", "deb [arch=amd64 check-valid-until=no] http://archive.example.com/ubuntu noble main\n")
	write(t, root, "etc/yum.repos.d/r.repo", "[baseos]\nname=x\nbaseurl=https://cdn.example.com/baseos\n  https://cdn2.example.com/baseos\n[extras]\nbaseurl=https://cdn.example.com/extras\n[appstream]\nbaseurl=https://cdn.example.com/as\nenabled=0\n")
	write(t, root, "var/cache/dnf/baseos-0123456789abcdef/repodata/repomd.xml", "<repomd><revision>1700000000</revision></repomd>")
	write(t, root, "var/cache/dnf/baseos-0123456789abcdef/repodata/repomd.xml.asc", "sig")
	write(t, root, "var/cache/dnf/extras-0123456789abcdef/repodata/repomd.xml", "<repomd><revision>10.2</revision><data><timestamp>1799990000</timestamp></data></repomd>")
	write(t, root, "var/cache/dnf/appstream-0123456789abcdef/repodata/repomd.xml", "<repomd><revision>1799999000</revision></repomd>")
	write(t, root, "var/lib/apt/lists/archive.example.com_ubuntu_dists_noble_InRelease", "Origin: x\nDate: Thu, 14 Jan 2027 08:00:00 UTC\n-----BEGIN PGP SIGNATURE-----\n")
	hs := Collect(root)
	var got []string
	for _, h := range hs {
		got = append(got, h.Repo+"="+h.Host+"/"+h.Scheme)
	}
	if strings.Join(got, ",") != "sources.list=archive.example.com/http,baseos=cdn.example.com/https,baseos=cdn2.example.com/https,extras=cdn.example.com/https,appstream=cdn.example.com/https" &&
		len(hs) != 5 {
		t.Fatalf("hosts %v", got)
	}
	repos, refused := Freshness(root, nil, now)
	byID := map[string]Repo{}
	for _, r := range repos {
		byID[r.ID] = r
	}
	if r := byID["baseos"]; r.Class != "update" || !r.Signed || r.RevisionSource != "revision" || r.AgeS != 100_000_000 || r.URL != "https://cdn.example.com/baseos" {
		t.Fatalf("baseos %+v", r)
	}
	if r := byID["extras"]; r.Class != "unknown" || r.RevisionSource != "timestamp" || r.Revision != 1799990000 {
		t.Fatalf("extras (Rocky-style revision) %+v", r)
	}
	if r := byID["archive.example.com_ubuntu_dists_noble"]; r.Manager != "apt" || r.Revision == 0 || !strings.Contains(strings.Join(r.Flags, ","), "check_valid_until_off") {
		t.Fatalf("apt %+v", r)
	}
	// check-valid-until=no is refused (unless its host is excepted); baseos is a stale update repo.
	if len(refused) != 2 || refused[0] != (Refused{"baseos", "stale"}) || refused[1] != (Refused{"archive.example.com_ubuntu_dists_noble", "valid_until_off"}) {
		t.Fatalf("refused %v", refused)
	}
	yes := true
	big := int64(90 * 86400)
	_, refused = Freshness(root, &payload.Freshness{RequireSignedMetadata: &yes, RPMUpdateMaxAgeS: &big, UpdateRepos: []string{"extras"},
		AllowCheckValidUntilOff: []string{"archive.example.com"}}, now)
	if len(refused) != 3 {
		t.Fatalf("require signed: %v", refused)
	}
}

// N271: apt suites are classed by suite. The real Ubuntu 24.04 lists of ubuntu-host on 23 Nov 2026: the release
// pocket noble keeps its 25 Apr 2024 Date and has no Valid-Until (static, age only); noble-updates and
// noble-security are update suites; a stale -updates suite is refused; update_repos/static_repos override.
func TestAptSuiteClasses(t *testing.T) {
	root := t.TempDir()
	now := time.Date(2026, 11, 23, 16, 30, 0, 0, time.UTC).Unix()
	write(t, root, "etc/apt/sources.list.d/ubuntu.sources", "Types: deb\nURIs: http://se.archive.ubuntu.com/ubuntu/\nSuites: noble noble-updates noble-backports\nComponents: main\n\n"+
		"Types: deb\nURIs: http://security.ubuntu.com/ubuntu/\nSuites: noble-security\nComponents: main\n")
	rel := func(date string) string { return "Origin: Ubuntu\nDate: " + date + "\n-----BEGIN PGP SIGNATURE-----\n" }
	lists := "var/lib/apt/lists/"
	write(t, root, lists+"se.archive.ubuntu.com_ubuntu_dists_noble_InRelease", rel("Thu, 25 Apr 2024 15:10:33 UTC"))
	write(t, root, lists+"se.archive.ubuntu.com_ubuntu_dists_noble-updates_InRelease", rel("Sun, 22 Nov 2026 12:45:37 UTC"))
	write(t, root, lists+"se.archive.ubuntu.com_ubuntu_dists_noble-backports_InRelease", rel("Sun, 22 Nov 2026 12:47:04 UTC"))
	write(t, root, lists+"security.ubuntu.com_ubuntu_dists_noble-security_InRelease", rel("Mon, 23 Nov 2026 15:31:32 UTC"))
	rs, refused := Freshness(root, nil, now)
	class := map[string]string{}
	for _, r := range rs {
		class[r.ID] = r.Class
	}
	if class["se.archive.ubuntu.com_ubuntu_dists_noble"] != "static" || class["se.archive.ubuntu.com_ubuntu_dists_noble-updates"] != "update" ||
		class["security.ubuntu.com_ubuntu_dists_noble-security"] != "update" || class["se.archive.ubuntu.com_ubuntu_dists_noble-backports"] != "unknown" {
		t.Fatalf("classes %v", class)
	}
	if len(refused) != 0 {
		t.Fatalf("the real noble case must not be refused (928 days old release pocket): %v", refused)
	}
	// noble-updates 20 days old: stale under the 14-day default, accepted with a 30-day limit or as a static suite.
	write(t, root, lists+"se.archive.ubuntu.com_ubuntu_dists_noble-updates_InRelease", rel("Tue, 03 Nov 2026 12:45:37 UTC"))
	if _, refused = Freshness(root, nil, now); len(refused) != 1 || refused[0] != (Refused{"se.archive.ubuntu.com_ubuntu_dists_noble-updates", "stale"}) {
		t.Fatalf("stale -updates: %v", refused)
	}
	month := int64(30 * 86400)
	if _, refused = Freshness(root, &payload.Freshness{MaxMetadataAgeS: &month}, now); len(refused) != 0 {
		t.Fatalf("30-day limit: %v", refused)
	}
	if _, refused = Freshness(root, &payload.Freshness{StaticRepos: []string{"*-updates"}}, now); len(refused) != 0 {
		t.Fatalf("static_repos override: %v", refused)
	}
	// update_repos makes the release pocket an update suite: then its 2024 Date is refused.
	write(t, root, lists+"se.archive.ubuntu.com_ubuntu_dists_noble-updates_InRelease", rel("Sun, 22 Nov 2026 12:45:37 UTC"))
	if _, refused = Freshness(root, &payload.Freshness{UpdateRepos: []string{"noble"}}, now); len(refused) != 1 || refused[0].ID != "se.archive.ubuntu.com_ubuntu_dists_noble" {
		t.Fatalf("update_repos override: %v", refused)
	}
}
