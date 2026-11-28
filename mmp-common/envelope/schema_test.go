// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package envelope

import (
	"testing"

	"mmp/common/refusal"
)

// DecodeChecked: the canonical check, then the type's payload schema, then the struct.
func TestDecodeChecked(t *testing.T) {
	const inst = "0192a3b4-c5d6-7e8f-9a0b-1c2d3e4f5a6b"
	open := func(typ string, payload any) *Opened {
		e, err := New(typ, 1, inst, payload)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := e.JSON()
		if err != nil {
			t.Fatal(err)
		}
		o, code, err := Open(raw, inst)
		if code != refusal.OK {
			t.Fatalf("open: %s %v", code, err)
		}
		return o
	}
	good := map[string]any{"device_id": "0193f0a2-0000-7000-8000-000000000001", "issued_at": 1,
		"job_ids": []string{"0193f0a2-0000-7000-8000-000000000064"}}
	var c cancel
	if code, path, err := open("CANCEL", good).DecodeChecked(&c); code != refusal.OK || c.IssuedAt != 1 {
		t.Fatalf("valid CANCEL: %s %q %v", code, path, err)
	}
	bad := map[string]any{"device_id": "0193f0a2-0000-7000-8000-000000000001", "issued_at": 1, "job_ids": []string{}}
	if code, path, _ := open("CANCEL", bad).DecodeChecked(nil); code != refusal.Schema || path != "/job_ids" {
		t.Fatalf("empty job_ids: got %s %q", code, path)
	}
	// HEALTH is a type (Common 4.3, R164) with a 256 KiB limit (13).
	if Limit("HEALTH") != 256<<10 {
		t.Fatalf("HEALTH limit %d", Limit("HEALTH"))
	}
	if code, path, _ := open("HEALTH", map[string]any{"seq": 1}).DecodeChecked(nil); code != refusal.Schema || path != "/boot" {
		t.Fatalf("HEALTH without boot: got %s %q", code, path)
	}
}
