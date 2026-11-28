// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package catalog holds the resumable CATALOG delivery rule (LLD Common 10.1, V1: the header comes first, items
// in digest order; the client resumes with catalog_pending/catalog_after).
package catalog

import "sort"

const Header = "HEADER"

type Item struct {
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
}

// Request is what the client sends: the generation it holds, the generation it's fetching, and the highest
// digest it holds contiguously from the start of that generation.
type Request struct {
	Held    int64   `json:"held"`
	Pending *int64  `json:"pending"`
	After   *string `json:"after"`
}

// ServerChunk returns what the server sends for one request: Header and/or item digests within budget bytes
// (at least one entry when anything is due).
func ServerChunk(gen, headerSize int64, items []Item, req Request, budget int64) []string {
	if req.Held == gen {
		return []string{}
	}
	sorted := append([]Item(nil), items...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Digest < sorted[j].Digest })
	out := []string{}
	var used int64
	resume := req.Pending != nil && *req.Pending == gen
	if !resume {
		out, used = append(out, Header), headerSize
	}
	for _, it := range sorted {
		if resume && req.After != nil && it.Digest <= *req.After {
			continue
		}
		if len(out) > 0 && used+it.Size > budget {
			break
		}
		out, used = append(out, it.Digest), used+it.Size
	}
	return out
}

// ClientAfter returns the highest digest the client holds contiguously from the lowest (nil when none).
func ClientAfter(active []string, have map[string]bool) *string {
	s := append([]string(nil), active...)
	sort.Strings(s)
	var after *string
	for i := range s {
		if !have[s[i]] {
			break
		}
		after = &s[i]
	}
	return after
}
