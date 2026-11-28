// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package baseline

import (
	"fmt"
	"slices"

	"mmp/common/payload"
)

// Defaults for settings no group sets (LLD Client 10.1; LLD Server 6.2 "global default").
var (
	DefaultCollectors   = map[string]int64{"inventory": 21600, "health": 300, "logs": 60}
	DefaultScanInterval = int64(43200)
)

// Windows returns the device's effective maintenance windows (Common 5.2, 8 step 6a): per class of the device that
// the baseline has, the windows whose ID SETTINGS.maintenance_window_ids selects. A device is inside when every
// class has an open window (window.Inside).
func Windows(b *payload.Baseline, classes []string, ids []string) [][]payload.Window {
	var out [][]payload.Window
	if b == nil {
		return nil
	}
	for _, c := range classes {
		cb, ok := b.Classes[c]
		if !ok {
			continue
		}
		var ws []payload.Window
		for _, w := range cb.MaintenanceWindows {
			if slices.Contains(ids, w.ID) {
				ws = append(ws, w)
			}
		}
		out = append(out, ws)
	}
	return out
}

// RebootWindows returns, per class of the device, its reboot windows. A class with no reboot windows doesn't
// restrict reboots (the slice-9 build notes).
func RebootWindows(b *payload.Baseline, classes []string) [][]payload.Window {
	var out [][]payload.Window
	if b == nil {
		return nil
	}
	for _, c := range classes {
		if cb, ok := b.Classes[c]; ok && len(cb.RebootWindows) > 0 {
			out = append(out, cb.RebootWindows)
		}
	}
	return out
}

// AllWindowIDs is the default maintenance_window_ids: every window ID of the device's classes, sorted.
func AllWindowIDs(b *payload.Baseline, classes []string) []string {
	out := []string{}
	if b == nil {
		return out
	}
	for _, c := range classes {
		for _, w := range b.Classes[c].MaintenanceWindows {
			if !slices.Contains(out, w.ID) {
				out = append(out, w.ID)
			}
		}
	}
	slices.Sort(out)
	return out
}

// StartMargin is the start margin of an action (or task kind) for the device: the largest of the classes'
// baseline values and the SETTINGS value (settings may only raise it, Common 5.2, 5.11).
func StartMargin(b *payload.Baseline, classes []string, s *payload.Settings, action string) int64 {
	var m int64
	if b != nil {
		for _, c := range classes {
			if cb, ok := b.Classes[c]; ok {
				m = max(m, cb.StartMarginS[action])
			}
		}
	}
	if s != nil {
		m = max(m, s.StartMarginS[action])
	}
	return m
}

// ValidateSettings checks SETTINGS against the baseline of the device's classes (Common 5.11): every selected window
// exists in a class of the device, collector intervals within every class's collector_limits, buffer within every
// class's buffer, log_filter_set allowed by every class that restricts it, update_source allowed by every class,
// start margins not below the baseline's. It returns the first violation as "field: reason"; nil means valid. A
// device with no class in the baseline can't have valid settings.
func ValidateSettings(b *payload.Baseline, classes []string, s *payload.Settings) error {
	if b == nil {
		return fmt.Errorf("baseline: none held")
	}
	var cbs []payload.ClassBaseline
	for _, c := range classes {
		if cb, ok := b.Classes[c]; ok {
			cbs = append(cbs, cb)
		}
	}
	if len(cbs) == 0 {
		return fmt.Errorf("classes: no class of the device is in the baseline")
	}
	for _, id := range s.MaintenanceWindowIDs {
		if !slices.Contains(AllWindowIDs(b, classes), id) {
			return fmt.Errorf("maintenance_window_ids: %q is in no class of the device", id)
		}
	}
	for name, iv := range s.Collectors {
		for _, cb := range cbs {
			if l, ok := cb.CollectorLimits[name]; ok && (iv < l.MinIntervalS || iv > l.MaxIntervalS) {
				return fmt.Errorf("collectors.%s: %d outside %d..%d", name, iv, l.MinIntervalS, l.MaxIntervalS)
			}
		}
	}
	for _, cb := range cbs {
		if s.Buffer.MaxBytes > cb.Buffer.MaxBytes || s.Buffer.MaxAgeS > cb.Buffer.MaxAgeS {
			return fmt.Errorf("buffer: above the baseline's %d bytes / %d s", cb.Buffer.MaxBytes, cb.Buffer.MaxAgeS)
		}
		if len(cb.AllowedLogFilterSets) > 0 && !slices.Contains(cb.AllowedLogFilterSets, s.LogFilterSet) {
			return fmt.Errorf("log_filter_set: %s not allowed by the baseline", s.LogFilterSet)
		}
		if s.UpdateSource != "" && !slices.Contains(cb.AllowedUpdateSources, s.UpdateSource) {
			return fmt.Errorf("update_source: %q not allowed by the baseline", s.UpdateSource)
		}
		for a, v := range s.StartMarginS {
			if v < cb.StartMarginS[a] {
				return fmt.Errorf("start_margin_s.%s: %d below the baseline's %d", a, v, cb.StartMarginS[a])
			}
		}
	}
	return nil
}
