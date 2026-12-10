// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package patchstate

import "sort"

// The rules of the Overview's patch part (tiles, Needs attention, Most widespread missing), shared by the GUI and
// the patch-summary mail (package notify) so both count the same way.

// Totals are the Overview tiles.
type Totals struct {
	Devices      int
	UpToDate     int
	MissingSec   int // missing critical or security updates (a scan that is too old doesn't count)
	MissingCrit  int // of those, devices missing critical security updates
	Restart      int // restart pending, whatever else is missing
	ScanTooOld   int
	Unknown      int
	NeverScanned int
}

// TotalsOf counts a fleet (as Fleet returns it) the way the Overview tiles do.
func TotalsOf(fleet []DeviceRow) Totals {
	t := Totals{Devices: len(fleet)}
	for _, d := range fleet {
		if d.RebootPending {
			t.Restart++
		}
		switch d.Status {
		case StatusUpToDate:
			t.UpToDate++
		case StatusMissingCritical:
			t.MissingCrit++
			t.MissingSec++
		case StatusMissingSecurity:
			t.MissingSec++
		case StatusScanTooOld:
			t.ScanTooOld++
		case StatusUnknown:
			t.Unknown++
		case StatusNeverScanned:
			t.NeverScanned++
		}
	}
	return t
}

// CriticalCount is a device's critical security updates in its newest scan (0 when unknown).
func CriticalCount(s *Scan) int64 {
	if s == nil || s.Critical == nil {
		return 0
	}
	return *s.Critical
}

// NeedsAttention returns every device that isn't up to date, the worst status first (the precedence of Statuses),
// then the most critical updates missing; equal devices keep the fleet's order.
func NeedsAttention(fleet []DeviceRow) []DeviceRow {
	rank := map[string]int{}
	for i, st := range Statuses {
		rank[st] = i
	}
	var attn []DeviceRow
	for _, d := range fleet {
		if d.Status != StatusUpToDate {
			attn = append(attn, d)
		}
	}
	sort.SliceStable(attn, func(i, j int) bool {
		a, b := attn[i], attn[j]
		if rank[a.Status] != rank[b.Status] {
			return rank[a.Status] < rank[b.Status]
		}
		return CriticalCount(a.Scan) > CriticalCount(b.Scan)
	})
	return attn
}

// IsSecurityUpdate says whether a missing update counts as a security update (the Updates page's rule).
func IsSecurityUpdate(u UpdateRow) bool {
	if u.Kind == KindPkg {
		return u.Security != nil && *u.Security
	}
	return u.Severity != "" || (u.Security != nil && *u.Security)
}

// Widespread returns the missing security updates by the number of devices missing them, most first (ByUpdate's
// order, severity, breaks ties). Devices whose scan is too old are left out (their lists aren't trusted), and an
// update only they miss is dropped. ups is ByUpdate's result, fleet Fleet's.
func Widespread(ups []UpdateRow, fleet []DeviceRow) []UpdateRow {
	status := make(map[string]string, len(fleet))
	for _, d := range fleet {
		status[d.DeviceID] = d.Status
	}
	var rows []UpdateRow
	for _, u := range ups {
		var devs []DeviceRef
		for _, d := range u.Devices {
			if status[d.DeviceID] != StatusScanTooOld {
				devs = append(devs, d)
			}
		}
		if len(devs) == 0 || !IsSecurityUpdate(u) {
			continue
		}
		u.Devices = devs
		rows = append(rows, u)
	}
	sort.SliceStable(rows, func(i, j int) bool { return len(rows[i].Devices) > len(rows[j].Devices) })
	return rows
}
