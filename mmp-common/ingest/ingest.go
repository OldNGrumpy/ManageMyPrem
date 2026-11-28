// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package ingest holds the server-side ingest rules for LOGBATCH (LLD Server 5.6, with V6: gaps are counted from
// the retention boundary) and INVENTORY (LLD Common 5.13). Clients use the same outcomes to clear their outbox.
package ingest

import "sort"

type Outcome string

const (
	Stored           Outcome = "stored"
	Duplicate        Outcome = "duplicate"
	Expired          Outcome = "expired"
	Rejected         Outcome = "rejected"
	RejectedConflict Outcome = "rejected_conflict"
	Replaced         Outcome = "replaced"
	Applied          Outcome = "applied"
	NeedFull         Outcome = "need_full"
)

// Acked reports whether the client may drop a log batch from its outbox.
func (o Outcome) Acked() bool { return o == Stored || o == Duplicate || o == Expired }

type LogState struct {
	Stored  map[int64]string // seq -> object digest
	Retired int64            // highest seq removed by retention
}

func (s *LogState) Ingest(seq int64, digest string, sigOK bool) Outcome {
	if !sigOK {
		return Rejected
	}
	if seq <= s.Retired {
		return Expired
	}
	if d, ok := s.Stored[seq]; ok {
		if d == digest {
			return Duplicate
		}
		return RejectedConflict
	}
	if s.Stored == nil {
		s.Stored = map[int64]string{}
	}
	s.Stored[seq] = digest
	return Stored
}

// Gaps lists missing seqs between the retention boundary and the highest stored seq.
func (s *LogState) Gaps() []int64 {
	gaps := []int64{}
	if len(s.Stored) == 0 {
		return gaps
	}
	k := make([]int64, 0, len(s.Stored))
	for q := range s.Stored {
		k = append(k, q)
	}
	sort.Slice(k, func(i, j int) bool { return k[i] < k[j] })
	for q := s.Retired + 1; q < k[len(k)-1]; q++ {
		if _, ok := s.Stored[q]; !ok {
			gaps = append(gaps, q)
		}
	}
	return gaps
}

type InvState struct {
	Cur     int64
	History map[int64]string // seq -> object digest of accepted inventories
}

// Ingest applies a full (base nil) or delta inventory.
func (s *InvState) Ingest(seq int64, kind string, base *int64, digest string) Outcome {
	if d, ok := s.History[seq]; ok {
		if d == digest {
			return Duplicate
		}
		return RejectedConflict
	}
	full := kind == "full" && seq > s.Cur
	delta := kind == "delta" && base != nil && *base == s.Cur && seq > s.Cur
	if !full && !delta {
		return NeedFull
	}
	if s.History == nil {
		s.History = map[int64]string{}
	}
	s.Cur, s.History[seq] = seq, digest
	if full {
		return Replaced
	}
	return Applied
}
