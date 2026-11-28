// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package wua holds the executor-side rules for Windows Update results that both sides must agree on.
package wua

import (
	"sort"

	"mmp/common/schema"
)

var severityRank = map[string]int{"Critical": 0, "Important": 1, "Moderate": 2, "Low": 3} // null and anything else: 4

func rank(u map[string]any) int {
	if s, ok := u["severity"].(string); ok {
		if r, ok := severityRank[s]; ok {
			return r
		}
	}
	return 4
}

// SelectUpdates orders updates by severity (Critical, Important, Moderate, Low, null), then by kb (byte order, null
// last), then by update_id, and keeps the first schema.WUAMaxUpdates; truncated reports whether any were dropped
// (change list v2.26 N121). The executor applies it to the updates of a wua.scan or wua.install result before signing.
// The input isn't modified.
func SelectUpdates(updates []any) (kept []any, truncated bool) {
	s := append([]any(nil), updates...)
	sort.SliceStable(s, func(i, j int) bool {
		a, b := s[i].(map[string]any), s[j].(map[string]any)
		if ra, rb := rank(a), rank(b); ra != rb {
			return ra < rb
		}
		ka, aok := a["kb"].(string)
		kb, bok := b["kb"].(string)
		if aok != bok {
			return aok // a kb sorts before null
		}
		if ka != kb {
			return ka < kb
		}
		ia, _ := a["update_id"].(string)
		ib, _ := b["update_id"].(string)
		return ia < ib
	})
	if len(s) > schema.WUAMaxUpdates {
		return s[:schema.WUAMaxUpdates], true
	}
	return s, false
}
