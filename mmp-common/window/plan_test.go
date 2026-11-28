// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package window

import (
	"errors"
	"testing"

	"mmp/common/internal/vectors"
	"mmp/common/payload"
	"mmp/common/refusal"
)

// TestPlanVectors runs the window_plan set (N297; reference ref.window_fits and ref.window_plan).
func TestPlanVectors(t *testing.T) {
	for _, c := range vectors.Load(t, "window_plan") {
		var in struct {
			Op      string             `json:"op"`
			Classes [][]payload.Window `json:"classes"`
		}
		vectors.Must(t, c.Input, &in)
		var raw map[string]any
		vectors.Must(t, c.Input, &raw)
		num := func(k string) int64 { f, _ := raw[k].(float64); return int64(f) }
		var exp struct{ Code string }
		var expRaw map[string]any
		vectors.Must(t, c.Expect, &expRaw)
		exp.Code, _ = expRaw["code"].(string)
		en := func(k string) int64 { f, _ := expRaw[k].(float64); return int64(f) }
		var a, b int64
		var err error
		switch in.Op {
		case "fit":
			a, b, err = Fits(in.Classes, num("now"), num("not_before"), num("not_after"), num("margin"))
		case "plan":
			a, b, err = Plan(in.Classes, num("not_before"), num("validity"), num("margin"), num("max_validity"), num("latest_not_before"))
		default:
			t.Fatalf("%s: op %q", c.Name, in.Op)
		}
		got := ""
		if errors.Is(err, ErrNone) {
			got = string(refusal.NoWindow)
		} else if err != nil {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		if got != exp.Code {
			t.Errorf("%s: code %q, want %q", c.Name, got, exp.Code)
			continue
		}
		if got != "" {
			continue
		}
		wa, wb := en("start"), en("end")
		if in.Op == "plan" {
			wa, wb = en("not_before"), en("not_after")
		}
		if a != wa || b != wb {
			t.Errorf("%s: %d..%d, want %d..%d", c.Name, a, b, wa, wb)
		}
	}
}
