// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package cborenc

import (
	"encoding/hex"
	"testing"
)

// RFC 8949 Appendix A examples.
func TestVectors(t *testing.T) {
	cases := []struct {
		v    any
		want string
	}{
		{0, "00"}, {23, "17"}, {24, "1818"}, {100, "1864"}, {1000, "1903e8"}, {1000000, "1a000f4240"},
		{int64(1000000000000), "1b000000e8d4a51000"}, {-1, "20"}, {-100, "3863"}, {-1000, "3903e7"},
		{[]byte{1, 2, 3, 4}, "4401020304"}, {"IETF", "6449455446"}, {"", "60"}, {true, "f5"}, {false, "f4"},
		{[]any{1, []any{2, 3}, []any{4, 5}}, "8301820203820405"},
		{Map{{"a", 1}, {"b", []any{2, 3}}}, "a26161016162820203"},
		{Map{{1, 2}, {3, -7}}, "a201020326"},
	}
	for _, c := range cases {
		b, err := Marshal(c.v)
		if err != nil || hex.EncodeToString(b) != c.want {
			t.Errorf("%v: got %x, want %s (%v)", c.v, b, c.want, err)
		}
	}
	if _, err := Marshal(1.5); err == nil {
		t.Fatal("float accepted")
	}
}
