// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package ingest

import (
	"encoding/json"
	"reflect"
	"testing"

	"mmp/common/internal/vectors"
)

func TestLogBatch(t *testing.T) {
	for _, c := range vectors.Load(t, "logbatch") {
		var in struct {
			State struct {
				Stored  map[string]string
				Retired int64 `json:"retired_seq"`
			}
			Batches []struct {
				Seq    int64
				Digest string
				SigOK  *bool `json:"sig_ok"`
			}
		}
		var ex struct {
			Results []Outcome
			Acked   []int64
			Gaps    []int64
		}
		vectors.Must(t, c.Input, &in)
		vectors.Must(t, c.Expect, &ex)
		s := LogState{Stored: map[int64]string{}, Retired: in.State.Retired}
		for k, v := range in.State.Stored {
			n, _ := json.Number(k).Int64()
			s.Stored[n] = v
		}
		var got []Outcome
		acked := []int64{}
		for _, b := range in.Batches {
			r := s.Ingest(b.Seq, b.Digest, b.SigOK == nil || *b.SigOK)
			got = append(got, r)
			if r.Acked() {
				acked = append(acked, b.Seq)
			}
		}
		if !reflect.DeepEqual(got, ex.Results) || !reflect.DeepEqual(acked, ex.Acked) || !reflect.DeepEqual(s.Gaps(), ex.Gaps) {
			t.Errorf("%s: got %v %v %v want %v %v %v", c.Name, got, acked, s.Gaps(), ex.Results, ex.Acked, ex.Gaps)
		}
	}
}

func TestInventory(t *testing.T) {
	for _, c := range vectors.Load(t, "inventory") {
		var in struct {
			State struct {
				Cur     int64 `json:"stored_seq"`
				History map[string]string
			}
			Items []struct {
				Seq    int64
				Kind   string
				Base   *int64 `json:"base_seq"`
				Digest string
			}
		}
		var ex struct {
			Results []Outcome
			Cur     int64 `json:"stored_seq"`
		}
		vectors.Must(t, c.Input, &in)
		vectors.Must(t, c.Expect, &ex)
		s := InvState{Cur: in.State.Cur, History: map[int64]string{}}
		for k, v := range in.State.History {
			n, _ := json.Number(k).Int64()
			s.History[n] = v
		}
		var got []Outcome
		for _, it := range in.Items {
			got = append(got, s.Ingest(it.Seq, it.Kind, it.Base, it.Digest))
		}
		if !reflect.DeepEqual(got, ex.Results) || s.Cur != ex.Cur {
			t.Errorf("%s: got %v %d want %v %d", c.Name, got, s.Cur, ex.Results, ex.Cur)
		}
	}
}
