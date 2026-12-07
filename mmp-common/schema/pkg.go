// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package schema

// pkg.list_updates and pkg.upgrade results (LLD Client 8.4 "Result data", slice 9b; proposed for Common 5.14, the slice-9 build notes
// N268): at most PkgMaxEntries packages per list, with truncated; a reason only with empty lists; package names as
// the action's parameter pattern allows; versions as the package manager prints them.

// PkgMaxEntries caps pkg.list_updates' list, PkgMaxUpgrade each list of pkg.upgrade, so the worst case fits the
// 256 KiB structured cap with the text caps below (asserted in schemagen.py).
const (
	PkgMaxEntries = 500
	PkgMaxUpgrade = 250
	PkgMaxCount   = 10000 // each pkg.list_updates count
)

// PkgCountKeys are the keys of pkg.list_updates' counts (JCS order).
var PkgCountKeys = []string{"other", "security"}

// PkgCountKey is the counts key of a listed package: security only when the manager maps advisories to packages
// (security_known); otherwise everything counts as other.
func PkgCountKey(securityKnown bool, security bool) string {
	if securityKnown && security {
		return "security"
	}
	return "other"
}

// PkgReasons are the failure reasons of pkg.* results.
var PkgReasons = []string{"no_package_manager", "package_manager_locked", "refresh_failed", "repo_stale", "list_failed",
	"upgrade_failed", "dpkg_interrupted"}

var (
	pkgName    = pat(`[a-z0-9][a-z0-9+._:-]{0,127}`)
	pkgVersion = pat(`[A-Za-z0-9+._:~^-]{1,100}`)
	pkgRepos   = arr{max: 100, item: obj{members: m("id", req(pat(`[^\x00-\x1f]{1,128}`)), "reason", req(enum("stale", "unsigned", "valid_until_off")))}}
	pkgLearned = arr{max: 128, item: pat(`https?://[a-z0-9.-]{1,253}`)}
	pkgEntry   = obj{members: m("name", req(pkgName), "from", opt(pkgVersion), "to", opt(pkgVersion))}
)

func pkgNoListsWithReason(lists ...string) rule {
	return func(o map[string]any, p string) (string, bool) {
		if _, has := o["reason"]; !has {
			return pass()
		}
		for _, l := range lists {
			if a, _ := o[l].([]any); len(a) > 0 {
				return fail(p + "/" + l)
			}
		}
		return pass()
	}
}

var pkgListUpdates = obj{members: m(
	"manager", req(enum("apt", "dnf", "zypper")),
	"updates", req(arr{max: PkgMaxEntries, item: obj{members: m("name", req(pkgName), "from", opt(pkgVersion), "to", req(pkgVersion),
		"security", req(tBool))}}),
	"security_known", req(tBool), // false where the manager doesn't map advisories to packages (zypper patches)
	"truncated", req(tBool),
	"repos_refused", req(pkgRepos),
	"learned_hosts", req(pkgLearned),
	"reason", opt(enum(PkgReasons...)),
	// Over every upgradable package, before the cut to PkgMaxEntries. Optional: results of clients older than counts
	// stay valid; a current client always sends it, also in a failed run (all 0).
	"counts", opt(countsObj(PkgCountKeys, PkgMaxCount)),
), rules: []rule{pkgNoListsWithReason("updates"), listCounts(PkgCountKeys, PkgMaxEntries, func(o, u map[string]any) string {
	return PkgCountKey(o["security_known"] == true, u["security"] == true)
}, func(o map[string]any, k string, c int64) bool { // no security count without security_known
	return k != "security" || c == 0 || o["security_known"] == true
})}}

var pkgUpgrade = obj{members: m(
	"manager", req(enum("apt", "dnf", "zypper")),
	"scope", req(enum("security", "all", "packages")),
	"installed", req(arr{max: PkgMaxUpgrade, item: pkgEntry}),
	"failed", req(arr{max: PkgMaxUpgrade, item: pkgEntry}),
	"truncated", req(tBool),
	"reboot_required", req(tBool),
	"audit", req(obj{members: m("interrupted", req(tBool), "repaired", req(tBool))}),
	"repos_refused", req(pkgRepos),
	"learned_hosts", req(pkgLearned),
	"reason", opt(enum(PkgReasons...)),
), rules: []rule{pkgNoListsWithReason("installed")}}
