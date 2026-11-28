// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package contractvectors

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
)

type vset struct {
	Set   string `json:"set"`
	Cases []struct {
		Name   string          `json:"name"`
		Input  json.RawMessage `json:"input"`
		Expect json.RawMessage `json:"expect"`
	} `json:"cases"`
}

func load(t *testing.T, name string) vset {
	b, err := os.ReadFile(filepath.Join("..", "testvectors", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var v vset
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Cases) == 0 {
		t.Fatalf("%s: no cases", name)
	}
	return v
}

func must(t *testing.T, b []byte, v any) {
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}

func TestRisk(t *testing.T) {
	for _, c := range load(t, "risk").Cases {
		var in struct {
			Kind, Action, Declared, Network, Reboot string
			RunAs                                   string `json:"run_as"`
			PolicyFloor                             string `json:"policy_floor"`
			History                                 string
			SandboxRestricted                       bool `json:"sandbox_restricted"`
			SandboxEnforceable                      bool `json:"sandbox_enforceable"`
			Exception                               bool
		}
		var ex struct{ Risk, Error string }
		must(t, c.Input, &in)
		must(t, c.Expect, &ex)
		r, e := EffectiveRisk(Task{in.Kind, in.Action, in.Declared, in.RunAs, in.Network, in.Reboot, in.PolicyFloor, in.History, in.SandboxRestricted, in.SandboxEnforceable, in.Exception})
		if r != ex.Risk || e != ex.Error {
			t.Errorf("%s: got %q/%q want %q/%q", c.Name, r, e, ex.Risk, ex.Error)
		}
	}
}

func TestURLPrefix(t *testing.T) {
	for _, c := range load(t, "urlprefix").Cases {
		var in struct{ URL, Prefix string }
		var ex struct {
			Match  bool
			Reason string
		}
		must(t, c.Input, &in)
		must(t, c.Expect, &ex)
		m, r := MatchPrefix(in.URL, in.Prefix)
		if m != ex.Match || r != ex.Reason {
			t.Errorf("%s: got %v %q want %v %q", c.Name, m, r, ex.Match, ex.Reason)
		}
	}
}

func revCases(t *testing.T, set string) {
	for _, c := range load(t, set).Cases {
		var in struct {
			State struct {
				Held    int64    `json:"held_seq"`
				Trusted []string `json:"trusted"`
				Union   []string `json:"union"`
				Thr     int      `json:"catalog_threshold"`
			}
			Envelopes []Revocation
		}
		var ex struct {
			Results []string
			Held    int64 `json:"held_seq"`
			Union   []string
		}
		must(t, c.Input, &in)
		must(t, c.Expect, &ex)
		s := RevState{in.State.Held, map[string]bool{}, map[string]bool{}, in.State.Thr}
		for _, x := range in.State.Trusted {
			s.Trusted[x] = true
		}
		for _, x := range in.State.Union {
			s.Union[x] = true
		}
		var got []string
		for _, e := range in.Envelopes {
			got = append(got, s.Install(e))
		}
		u := []string{}
		for k := range s.Union {
			u = append(u, k)
		}
		sort.Strings(u)
		if ex.Union == nil {
			ex.Union = []string{}
		}
		if !reflect.DeepEqual(got, ex.Results) || s.Held != ex.Held || !reflect.DeepEqual(u, ex.Union) {
			t.Errorf("%s: got %v held %d union %d, want %v held %d union %d", c.Name, got, s.Held, len(u), ex.Results, ex.Held, len(ex.Union))
		}
	}
}

func TestRevocation(t *testing.T)          { revCases(t, "revocation") }
func TestLifecycleEnrollment(t *testing.T) { revCases(t, "lifecycle_enrollment") }

func TestLogBatch(t *testing.T) {
	for _, c := range load(t, "logbatch").Cases {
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
			Results []string
			Acked   []int64
			Gaps    []int64
		}
		must(t, c.Input, &in)
		must(t, c.Expect, &ex)
		s := LogState{map[int64]string{}, in.State.Retired}
		for k, v := range in.State.Stored {
			n, _ := json.Number(k).Int64()
			s.Stored[n] = v
		}
		var got []string
		acked := []int64{}
		for _, b := range in.Batches {
			r := s.Ingest(b.Seq, b.Digest, b.SigOK == nil || *b.SigOK)
			got = append(got, r)
			if r == "stored" || r == "duplicate" || r == "expired" {
				acked = append(acked, b.Seq)
			}
		}
		if !reflect.DeepEqual(got, ex.Results) || !reflect.DeepEqual(acked, ex.Acked) || !reflect.DeepEqual(s.Gaps(), ex.Gaps) {
			t.Errorf("%s: got %v %v %v want %v %v %v", c.Name, got, acked, s.Gaps(), ex.Results, ex.Acked, ex.Gaps)
		}
	}
}

func TestInventory(t *testing.T) {
	for _, c := range load(t, "inventory").Cases {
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
			Results []string
			Cur     int64 `json:"stored_seq"`
		}
		must(t, c.Input, &in)
		must(t, c.Expect, &ex)
		s := InvState{in.State.Cur, map[int64]string{}}
		for k, v := range in.State.History {
			n, _ := json.Number(k).Int64()
			s.History[n] = v
		}
		var got []string
		for _, it := range in.Items {
			got = append(got, s.Ingest(it.Seq, it.Kind, it.Base, it.Digest))
		}
		if !reflect.DeepEqual(got, ex.Results) || s.Cur != ex.Cur {
			t.Errorf("%s: got %v %d want %v %d", c.Name, got, s.Cur, ex.Results, ex.Cur)
		}
	}
}

func TestCatalogDelivery(t *testing.T) {
	for _, c := range load(t, "catalog_delivery").Cases {
		var in struct {
			Catalog struct {
				Generation int64     `json:"generation"`
				HeaderSize int64     `json:"header_size"`
				Items      []CatItem `json:"items"`
			}
			Budget int64
		}
		var ex struct {
			Steps []struct {
				Request   CatReq
				Response  []string
				Received  []string
				After     *string `json:"client_after"`
				Activated bool
			}
		}
		must(t, c.Input, &in)
		must(t, c.Expect, &ex)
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
			for _, d := range st.Received { // what the vector says actually arrived (connection drop simulated)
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

func TestFleetReference(t *testing.T) {
	for _, c := range load(t, "fleet_reference").Cases {
		var in struct {
			History    []Hist
			Now        int64
			Grace      int64
			DeviceRev  int64 `json:"device_revision"`
			KeyDevices *int  `json:"key_devices"`
		}
		var ex struct {
			Reference *int64
			Stale     bool
		}
		must(t, c.Input, &in)
		must(t, c.Expect, &ex)
		kd := 10
		if in.KeyDevices != nil {
			kd = *in.KeyDevices
		}
		r := FleetReference(in.History, in.Now, in.Grace, kd)
		stale := r != nil && in.DeviceRev < *r
		if (r == nil) != (ex.Reference == nil) || r != nil && *r != *ex.Reference || stale != ex.Stale {
			t.Errorf("%s: got %v %v want %v %v", c.Name, r, stale, ex.Reference, ex.Stale)
		}
	}
}
