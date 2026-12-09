// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package patchstate

import (
	"database/sql"
	"errors"
)

// scan is what one successful scan result says, in the columns of device_scan and device_missing.
type scan struct {
	kind             string
	source, endpoint sql.NullString
	truncated        bool
	securityKnown    sql.NullBool  // NULL for wua
	critical         sql.NullInt64 // NULL for pkg
	security         sql.NullInt64 // NULL when security_known is false
	other, total     int64
	exact            bool
	rows             []missing
}

type missing struct {
	updateID, kb, title, severity, categories, reboot, name, from, to sql.NullString
	class                                                             sql.NullString // wua classification key; NULL unknown
	size                                                              sql.NullInt64
	security                                                          sql.NullBool
}

// wuaSecurity are the MSRC severities counted as security (Critical has its own count; null is "other").
var wuaSecurity = []string{"important", "moderate", "low"}

// parseScan reads a wua.scan or pkg.list_updates structured result that passed its schema (Common 5.14, slice 9b).
// The totals come from counts when the result carries it (clients from the patch-status change on), else from the
// listed rows; exact is false only when the list was truncated and counts is missing (the numbers are then lower
// bounds). Windows: critical = severity Critical, security = Important + Moderate + Low, other = severity null.
// Linux: no critical; security = rows marked security (unknown when security_known is false, everything then
// counting as other).
func parseScan(action string, s map[string]any) (*scan, error) {
	ups, ok := s["updates"].([]any)
	if !ok {
		return nil, errors.New("patchstate: no updates list")
	}
	sc := &scan{truncated: s["truncated"] == true}
	counts, hasCounts := s["counts"].(map[string]any)
	sc.exact = hasCounts || !sc.truncated
	switch action {
	case "wua.scan":
		sc.kind = KindWUA
		src, ok := s["source_used"].(string)
		sc.source = nullStr(src, ok)
		ep, ok := s["source_endpoint"].(string)
		sc.endpoint = nullStr(clip(ep, 512), ok)
		var crit, sec, other int64
		for _, u := range ups {
			m, _ := u.(map[string]any)
			row := missing{}
			row.updateID = str(m, "update_id", 36)
			row.kb = str(m, "kb", 10)
			row.title = str(m, "title", 200)
			row.severity = str(m, "severity", 16)
			cats, _ := m["categories"].([]any)
			if cats != nil {
				row.categories = jsonOf(cats)
			}
			row.class = wuaClass(m, cats)
			if n, ok := m["size"].(int64); ok {
				row.size = sql.NullInt64{Int64: n, Valid: true}
			}
			row.reboot = str(m, "reboot", 8)
			sc.rows = append(sc.rows, row)
			switch row.severity.String {
			case "Critical":
				crit++
			case "Important", "Moderate", "Low":
				sec++
			default:
				other++
			}
		}
		if hasCounts {
			crit, sec, other = num(counts, "critical"), 0, num(counts, "unrated")
			for _, k := range wuaSecurity {
				sec += num(counts, k)
			}
		}
		sc.critical = sql.NullInt64{Int64: crit, Valid: true}
		sc.security = sql.NullInt64{Int64: sec, Valid: true}
		sc.other, sc.total = other, crit+sec+other
	case "pkg.list_updates":
		sc.kind = KindPkg
		mgr, ok := s["manager"].(string)
		sc.source = nullStr(mgr, ok)
		known := s["security_known"] == true
		sc.securityKnown = sql.NullBool{Bool: known, Valid: true}
		var sec, other int64
		for _, u := range ups {
			m, _ := u.(map[string]any)
			row := missing{name: str(m, "name", 128), from: str(m, "from", 100), to: str(m, "to", 100)}
			isSec := m["security"] == true
			if known {
				row.security = sql.NullBool{Bool: isSec, Valid: true}
			}
			if known && isSec {
				sec++
			} else {
				other++
			}
			sc.rows = append(sc.rows, row)
		}
		if hasCounts {
			sec, other = num(counts, "security"), num(counts, "other")
			if !known { // security is 0 then; everything counts as other
				sec, other = 0, sec+other
			}
		}
		if known {
			sc.security = sql.NullInt64{Int64: sec, Valid: true}
		}
		sc.other, sc.total = other, sec+other
	default:
		return nil, errors.New("patchstate: not a scan action")
	}
	return sc, nil
}

// wuaClass is a wua.scan row's classification key: the classification member (clients from the classification
// change on), else derived from the English category names (the first match in the order of Classifications), else
// NULL (an older client on a localized system, or no classification category).
func wuaClass(m map[string]any, cats []any) sql.NullString {
	if k, ok := m["classification"].(string); ok && classLabels[k] != "" {
		return sql.NullString{String: k, Valid: true}
	}
	if k := classOfNames(cats); k != "" {
		return sql.NullString{String: k, Valid: true}
	}
	return sql.NullString{}
}

// classOfNames maps English classification category names to a key, the first in the order of Classifications; ""
// when no name is known.
func classOfNames(cats []any) string {
	have := map[string]bool{}
	for _, c := range cats {
		if n, ok := c.(string); ok && classFromName[n] != "" {
			have[classFromName[n]] = true
		}
	}
	for _, k := range Classifications {
		if have[k] {
			return k
		}
	}
	return ""
}

// str is o[k] when it is a string, clipped to n characters; NULL otherwise.
func str(o map[string]any, k string, n int) sql.NullString {
	s, ok := o[k].(string)
	return nullStr(clip(s, n), ok)
}

// num is o[k] when it is a non-negative integer (canon tree int64, or a JSON number), else 0.
func num(o map[string]any, k string) int64 {
	switch v := o[k].(type) {
	case int64:
		return max(v, 0)
	case float64:
		return max(int64(v), 0)
	case interface{ Int64() (int64, error) }:
		n, _ := v.Int64()
		return max(n, 0)
	}
	return 0
}
