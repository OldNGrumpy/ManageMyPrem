// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package artifact

import (
	"testing"

	"mmp/common/internal/vectors"
)

func TestVectors(t *testing.T) {
	for _, c := range vectors.Load(t, "urlprefix") {
		var in struct{ URL, Prefix string }
		var ex struct {
			Match  bool
			Reason string
		}
		vectors.Must(t, c.Input, &in)
		vectors.Must(t, c.Expect, &ex)
		m, r := MatchPrefix(in.URL, in.Prefix)
		if m != ex.Match || r != ex.Reason {
			t.Errorf("%s: got %v %q want %v %q", c.Name, m, r, ex.Match, ex.Reason)
		}
	}
}
