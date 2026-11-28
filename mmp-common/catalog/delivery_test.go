// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package catalog

import (
	"reflect"
	"testing"

	"mmp/common/internal/vectors"
)

func TestVectors(t *testing.T) {
	for _, c := range vectors.Load(t, "catalog_delivery") {
		var in struct {
			Catalog struct {
				Generation int64  `json:"generation"`
				HeaderSize int64  `json:"header_size"`
				Items      []Item `json:"items"`
			}
			Budget int64
		}
		var ex struct {
			Steps []struct {
				Request   Request
				Response  []string
				Received  []string
				After     *string `json:"client_after"`
				Activated bool
			}
		}
		vectors.Must(t, c.Input, &in)
		vectors.Must(t, c.Expect, &ex)
		var active []string
		for _, it := range in.Catalog.Items {
			active = append(active, it.Digest)
		}
		have := map[string]bool{}
		for i, st := range ex.Steps {
			resp := ServerChunk(in.Catalog.Generation, in.Catalog.HeaderSize, in.Catalog.Items, st.Request, in.Budget)
			if !reflect.DeepEqual(resp, st.Response) {
				t.Errorf("%s step %d: response %v want %v", c.Name, i, resp, st.Response)
			}
			for _, d := range st.Received {
				have[d] = true
			}
			a := ClientAfter(active, have)
			if (a == nil) != (st.After == nil) || a != nil && *a != *st.After {
				t.Errorf("%s step %d: after %v want %v", c.Name, i, a, st.After)
			}
			if got := len(have) == len(active); got != st.Activated {
				t.Errorf("%s step %d: activated %v want %v", c.Name, i, got, st.Activated)
			}
		}
	}
}
