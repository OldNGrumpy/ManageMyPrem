// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package vectors loads the shared ContractVectors test files for the library tests.
package vectors

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type Case struct {
	Name   string          `json:"name"`
	Input  json.RawMessage `json:"input"`
	Expect json.RawMessage `json:"expect"`
}

// Dir finds ContractVectors/testvectors: $MMP_VECTORS, else next to the module (../ContractVectors).
func Dir(t testing.TB) string {
	if d := os.Getenv("MMP_VECTORS"); d != "" {
		return d
	}
	wd, _ := os.Getwd()
	for d := wd; d != filepath.Dir(d); d = filepath.Dir(d) {
		c := filepath.Join(d, "ContractVectors", "testvectors")
		if st, err := os.Stat(c); err == nil && st.IsDir() {
			return c
		}
	}
	t.Fatal("ContractVectors/testvectors not found; set MMP_VECTORS")
	return ""
}

func Load(t testing.TB, set string) []Case {
	b, err := os.ReadFile(filepath.Join(Dir(t), set+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Cases []Case `json:"cases"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Cases) == 0 {
		t.Fatalf("%s: no cases", set)
	}
	return v.Cases
}

func Must(t testing.TB, b []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}
