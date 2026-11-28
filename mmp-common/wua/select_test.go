// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package wua

import (
	"encoding/json"
	"reflect"
	"testing"

	"mmp/common/canon"
	"mmp/common/internal/vectors"
)

// TestVectors runs the `wua_select` set (ContractVectors/python/schemagen.py, reference ref.select_updates).
func TestVectors(t *testing.T) {
	for _, c := range vectors.Load(t, "wua_select") {
		var in struct {
			Updates json.RawMessage `json:"updates"`
		}
		var want struct {
			Kept      []string `json:"kept"`
			Truncated bool     `json:"truncated"`
		}
		vectors.Must(t, c.Input, &in)
		vectors.Must(t, c.Expect, &want)
		v, err := canon.Parse(in.Updates)
		if err != nil {
			t.Fatal(err)
		}
		before, _ := canon.Canonical(v)
		kept, truncated := SelectUpdates(v.([]any))
		got := []string{}
		for _, u := range kept {
			got = append(got, u.(map[string]any)["update_id"].(string))
		}
		if !reflect.DeepEqual(got, want.Kept) || truncated != want.Truncated {
			t.Errorf("%s: got %v %v, want %v %v", c.Name, got, truncated, want.Kept, want.Truncated)
		}
		if after, _ := canon.Canonical(v); string(after) != string(before) {
			t.Errorf("%s: input modified", c.Name)
		}
	}
}
