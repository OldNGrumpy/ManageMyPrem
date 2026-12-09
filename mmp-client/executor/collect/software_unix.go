// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows

package collect

import (
	"context"
	"log"
	"os"
	"os/exec"
	"time"
)

// runQuery runs a read-only package query directly (no shell, no transient unit: it changes nothing and needs no
// network) with a time limit.
var runQuery = func(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).Output()
	return string(out), err
}

// hasDpkg says whether this is a dpkg system (its status database exists); otherwise rpm is asked.
var hasDpkg = func() bool { _, err := os.Stat("/var/lib/dpkg/status"); return err == nil }

// packagesSection adds packages and packages_truncated to sections. When the query fails or lists nothing, the
// section is left out (the server keeps the stored list).
func packagesSection(sections map[string]any, lg *log.Logger) {
	var ps []Package
	var mgr string
	if hasDpkg() {
		mgr = "dpkg-query"
		out, err := runQuery("dpkg-query", "-W", "-f=${Status}\t${Package}\t${Version}\t${Architecture}\n")
		if err != nil {
			logf(lg, "inventory: dpkg-query: %v", err)
			return
		}
		ps = parseDpkg(out)
	} else {
		if _, err := exec.LookPath("rpm"); err != nil {
			return // no supported package manager
		}
		mgr = "rpm"
		out, err := runQuery("rpm", "-qa", "--qf", "%{NAME}\t%{EPOCH}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n")
		if err != nil {
			logf(lg, "inventory: rpm -qa: %v", err)
			return
		}
		ps = parseRPM(out)
	}
	items, truncated, dropped := packageList(ps)
	if dropped > 0 {
		logf(lg, "inventory: %s: %d packages left out (name, version or arch outside the INVENTORY schema)", mgr, dropped)
	}
	if len(items) == 0 {
		return
	}
	sections["packages"], sections["packages_truncated"] = items, truncated
}

func logf(lg *log.Logger, format string, args ...any) {
	if lg != nil {
		lg.Printf(format, args...)
	}
}
