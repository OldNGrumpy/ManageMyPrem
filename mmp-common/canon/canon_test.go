// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package canon

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestCaseSensitiveMembers(t *testing.T) {
	var out struct {
		DeviceID string `json:"device_id"`
	}
	err := Decode([]byte(`{"device_id":"A","Device_id":"B"}`), &out)
	if !errors.Is(err, ErrUnknown) {
		t.Fatalf("Device_id accepted: %v %+v", err, out)
	}
	if err := Decode([]byte(`{"device_id":"A"}`), &out); err != nil || out.DeviceID != "A" {
		t.Fatalf("plain decode: %v %+v", err, out)
	}
}

// Slice 1: json.RawMessage members take any strictly parsed value and receive its JCS bytes, so the agent API and
// IPC bodies can carry envelopes verbatim; the rest of the struct keeps the exact member check.
func TestRawMessageMember(t *testing.T) {
	var out struct {
		Env   json.RawMessage   `json:"env"`
		Items []json.RawMessage `json:"items"`
	}
	in := []byte(`{"env": {"b": 1, "a": [true, null]}, "items": [{"y":"2","x":1}, "s"]}`)
	if err := Decode(in, &out); err != nil {
		t.Fatal(err)
	}
	if string(out.Env) != `{"a":[true,null],"b":1}` || len(out.Items) != 2 || string(out.Items[0]) != `{"x":1,"y":"2"}` {
		t.Fatalf("got %s %s", out.Env, out.Items)
	}
	if err := Decode([]byte(`{"env":{},"Env":{}}`), &out); !errors.Is(err, ErrUnknown) {
		t.Fatalf("case variant next to a raw member accepted: %v", err)
	}
	if err := Decode([]byte(`{"env":{"a":1,"a":2}}`), &out); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate inside a raw member accepted: %v", err)
	}
}
