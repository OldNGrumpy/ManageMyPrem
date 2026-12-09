// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package schema

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"mmp/common/canon"
	"mmp/common/internal/vectors"
	"mmp/common/refusal"
)

// TestVectors runs the `schema` set (ContractVectors/python/schemagen.py, reference schemas.py).
func TestVectors(t *testing.T) {
	cases := vectors.Load(t, "schema")
	seen := map[string]bool{}
	for _, c := range cases {
		var in struct {
			Type    string          `json:"type"`
			Payload json.RawMessage `json:"payload"`
		}
		var want struct {
			Code refusal.Code `json:"code"`
			Path string       `json:"path"`
		}
		vectors.Must(t, c.Input, &in)
		vectors.Must(t, c.Expect, &want)
		seen[in.Type] = true
		var code refusal.Code
		var path string
		if action, ok := strings.CutPrefix(in.Type, "builtin/"); ok { // N129: the whole RESULT, after its schema and Structured
			v, err := parse(in.Payload)
			if err != nil {
				t.Fatalf("%s: %v", c.Name, err)
			}
			if code, path := ValidateValue("RESULT", v); code != refusal.OK {
				t.Fatalf("%s: RESULT schema refuses at %q", c.Name, path)
			}
			if st, has := v.(map[string]any)["structured"]; has {
				if code, path := Structured(action, st); code != refusal.OK {
					t.Fatalf("%s: Structured refuses at %q", c.Name, path)
				}
			}
			code, path = BuiltinResult(action, v)
		} else if action, ok := strings.CutPrefix(in.Type, "structured/"); ok {
			if _, known := structured[action]; !known {
				t.Fatalf("%s: no structured schema for %s", c.Name, action)
			}
			v, err := parse(in.Payload)
			if err != nil {
				t.Fatalf("%s: %v", c.Name, err)
			}
			code, path = Structured(action, v)
		} else {
			code, path, _ = Validate(in.Type, in.Payload)
		}
		if code != want.Code || path != want.Path {
			t.Errorf("%s: got %q %q, want %q %q", c.Name, code, path, want.Code, want.Path)
		}
	}
	for _, typ := range Types() {
		if !seen[typ] {
			t.Errorf("type %s has no vector", typ)
		}
	}
	for _, a := range StructuredActions() {
		if !seen["structured/"+a] {
			t.Errorf("structured result %s has no vector", a)
		}
	}
}

func TestValidateBytes(t *testing.T) {
	ok := `{"device_id":"0193f0a2-0000-7000-8000-000000000001","issued_at":1,"job_ids":["0193f0a2-0000-7000-8000-000000000064"]}`
	if code, _, err := Validate("CANCEL", []byte(ok)); code != refusal.OK {
		t.Fatalf("valid CANCEL refused: %v", err)
	}
	for _, tc := range []struct {
		payload string
		code    refusal.Code
		typ     string
	}{
		{`{"issued_at":1,"issued_at":2}`, refusal.NonCanonical, "CANCEL"},
		{`{"issued_at":1.5}`, refusal.NonCanonical, "CANCEL"},
		{ok, refusal.Envelope, "NOPE"},
	} {
		if code, _, _ := Validate(tc.typ, []byte(tc.payload)); code != tc.code {
			t.Errorf("%s %s: got %q, want %q", tc.typ, tc.payload, code, tc.code)
		}
	}
	// JSON pointer escaping of member names with '/' and '~'.
	if code, path, _ := Validate("CANCEL", []byte(`{"a/b~c":1}`)); code != refusal.Schema || path != "/a~1b~0c" {
		t.Errorf("got %q %q", code, path)
	}
}

// The wua.scan caps keep the worst case inside the 256 KiB structured cap (N121): 100 updates, 200-character titles and
// six 64-character categories of 4-byte code points, maximal numbers, truncated (N121), a 512-character source_endpoint (N131), counts at their cap, the longest classification: 253,901 bytes.
func TestWUAScanWorstCase(t *testing.T) {
	e := "\U0001F600"
	ups := make([]any, WUAMaxUpdates)
	for i := range ups {
		cats := make([]any, 6)
		for j := range cats {
			cats[j] = strings.Repeat(e, 63) + string(rune('A'+j))
		}
		ups[i] = map[string]any{"update_id": fmt.Sprintf("%08x-0000-4000-8000-000000000000", i), "kb": "KB12345678",
			"title": strings.Repeat(e, 200), "categories": cats, "severity": "Important", "size": int64(1<<53 - 1), "reboot": "always",
			"classification": "update_rollup"}
	}
	v := map[string]any{"source_used": "wsus", "source_endpoint": "http://" + strings.Repeat("w", 505), "truncated": true, "updates": ups, "held_back": map[string]any{"paused_until": int64(1<<53 - 1),
		"quality_deferral_days": int64(365), "feature_deferral_days": int64(365), "deferral_active": false},
		"counts": map[string]any{"critical": int64(WUAMaxCount), "important": int64(WUAMaxCount), "low": int64(WUAMaxCount),
			"moderate": int64(WUAMaxCount), "unrated": int64(WUAMaxCount)}}
	if code, path := Structured("wua.scan", v); code != refusal.OK {
		t.Fatalf("worst case refused at %q", path)
	}
	c, err := canon.Canonical(v)
	if err != nil || len(c) != 253901 || len(c) > 256<<10 {
		t.Fatalf("worst case is %d JCS bytes (%v)", len(c), err)
	}
}

// Installed software (software.go): each list at its cap with its worst-case members fits the 8 MiB INVENTORY
// envelope as base64 (programs: texts of quotes, each escaped to two bytes), and one item more is refused.
func TestInventorySoftwareWorstCase(t *testing.T) {
	pkg := map[string]any{"name": strings.Repeat("a", 128), "version": strings.Repeat("1", 128), "arch": strings.Repeat("a", 32)}
	prog := map[string]any{"name": strings.Repeat(`"`, SoftwareNameBytes), "version": strings.Repeat(`"`, SoftwareVersionBytes),
		"publisher": strings.Repeat(`"`, SoftwarePubBytes), "install_date": "20240101", "source": "hklm_wow6432"}
	for _, c := range []struct {
		list string
		item map[string]any
		cap  int
		want int
	}{{"packages", pkg, SoftwareMaxPackages, 3230605}, {"programs", prog, SoftwareMaxPrograms, 4930605}} {
		items := make([]any, c.cap)
		for i := range items {
			items[i] = c.item
		}
		inv := map[string]any{"device_id": "01928f3e-0000-7000-8000-000000000001", "seq": int64(41), "kind": "full",
			"collected_at": int64(1763450000), "boot": map[string]any{"id": "6f1c2d9e-8a7b-4c3d-9e2f-1a2b3c4d5e6f", "time": int64(1763400000)},
			"sections": map[string]any{"os": map[string]any{"name": "Ubuntu", "version": "24.04"}, "updates": map[string]any{"pending": []any{}},
				"reboot_pending": map[string]any{"pending": false, "sources": []any{}},
				"repos": []any{map[string]any{"id": "noble-updates", "manager": "apt", "url": "https://archive.ubuntu.com/ubuntu",
					"revision": int64(1763446400), "revision_source": "date", "signed_metadata": true, "class": "update", "age_s": int64(3600),
					"freshness_flags": []any{}}},
				"services": []any{map[string]any{"name": "sshd.service", "state": "running"}},
				c.list: items, c.list + "_truncated": true}}
		if code, path := ValidateValue("INVENTORY", inv); code != refusal.OK {
			t.Fatalf("%s worst case refused at %q", c.list, path)
		}
		b, err := canon.Canonical(inv)
		if err != nil || len(b) != c.want || (len(b)+2)/3*4 >= 8<<20 {
			t.Fatalf("%s worst case is %d JCS bytes (%v)", c.list, len(b), err)
		}
		inv["sections"].(map[string]any)[c.list] = append(items, c.item)
		if code, path := ValidateValue("INVENTORY", inv); code != refusal.Schema || path != "/sections/"+c.list {
			t.Fatalf("%s over the cap: %s %q", c.list, code, path)
		}
	}
}
