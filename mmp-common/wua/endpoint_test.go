// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package wua

import (
	"encoding/json"
	"testing"

	"mmp/common/canon"
	"mmp/common/internal/vectors"
)

// TestEndpointVectors runs the `wua_endpoint` set (N131; reference ref.normalize_endpoint).
func TestEndpointVectors(t *testing.T) {
	for _, c := range vectors.Load(t, "wua_endpoint") {
		var in struct {
			Raw string `json:"raw"`
		}
		var want struct {
			Endpoint string `json:"endpoint"`
			OK       bool   `json:"ok"`
		}
		vectors.Must(t, c.Input, &in)
		vectors.Must(t, c.Expect, &want)
		got, err := NormalizeEndpoint(in.Raw)
		if got != want.Endpoint || (err == nil) != want.OK {
			t.Errorf("%s: got %q %v, want %q %v", c.Name, got, err, want.Endpoint, want.OK)
		}
	}
}

// TestOutcomeVectors runs the `wua_outcome` set (N130; reference ref.install_outcome).
func TestOutcomeVectors(t *testing.T) {
	for _, c := range vectors.Load(t, "wua_outcome") {
		var in struct {
			Structured json.RawMessage `json:"structured"`
		}
		var want struct {
			Outcome string `json:"outcome"`
		}
		vectors.Must(t, c.Input, &in)
		vectors.Must(t, c.Expect, &want)
		v, err := canon.Parse(in.Structured)
		if err != nil {
			t.Fatal(err)
		}
		if got := InstallOutcome(v.(map[string]any)); got != want.Outcome {
			t.Errorf("%s: got %s, want %s", c.Name, got, want.Outcome)
		}
	}
}
