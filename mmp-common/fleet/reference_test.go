// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package fleet

import (
	"testing"

	"mmp/common/internal/vectors"
)

func TestVectors(t *testing.T) {
	for _, c := range vectors.Load(t, "fleet_reference") {
		var in struct {
			History    []Revision
			Now        int64
			Grace      int64
			DeviceRev  int64 `json:"device_revision"`
			KeyDevices *int  `json:"key_devices"`
		}
		var ex struct {
			Reference *int64
			Stale     bool
		}
		vectors.Must(t, c.Input, &in)
		vectors.Must(t, c.Expect, &ex)
		kd := 10
		if in.KeyDevices != nil {
			kd = *in.KeyDevices
		}
		r := Reference(in.History, in.Now, in.Grace, kd)
		if (r == nil) != (ex.Reference == nil) || r != nil && *r != *ex.Reference || Stale(in.DeviceRev, r) != ex.Stale {
			t.Errorf("%s: got %v %v want %v %v", c.Name, r, Stale(in.DeviceRev, r), ex.Reference, ex.Stale)
		}
	}
}
