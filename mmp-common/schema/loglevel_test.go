// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package schema

import (
	"testing"

	"mmp/common/internal/vectors"
)

// TestLogLevel runs the `log_level` set (ContractVectors/python/schemagen.py, N71).
func TestLogLevel(t *testing.T) {
	for _, c := range vectors.Load(t, "log_level") {
		var in struct {
			Source string `json:"source"`
			N      int64  `json:"n"`
		}
		var want struct {
			Level string `json:"level"`
			OK    bool   `json:"ok"`
		}
		vectors.Must(t, c.Input, &in)
		vectors.Must(t, c.Expect, &want)
		if level, ok := LogLevel(in.Source, in.N); level != want.Level || ok != want.OK {
			t.Errorf("%s: got %q %v, want %q %v", c.Name, level, ok, want.Level, want.OK)
		}
	}
}
