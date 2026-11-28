// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package window

import (
	"testing"
	"time"

	"mmp/common/payload"
)

func at(s string) int64 {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t.Unix()
}

func TestContainsAndNext(t *testing.T) {
	night := payload.Window{ID: "night", Days: []string{"sat"}, Start: "22:00", End: "02:00", TZ: "Europe/Stockholm"}
	always := payload.Window{ID: "always", Days: []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}, Start: "00:00", End: "23:59", TZ: "UTC"}
	for s, want := range map[string]bool{
		"2026-11-21T21:30:00Z": true,  // Sat 22:30 CET
		"2026-11-22T00:30:00Z": true,  // Sun 01:30 CET, the part after midnight
		"2026-11-22T01:00:00Z": false, // Sun 02:00 CET, end is exclusive
		"2026-11-21T20:59:00Z": false, // Sat 21:59 CET
		"2026-11-22T21:30:00Z": false, // Sun 22:30 CET: Sunday isn't listed
	} {
		if got, err := Contains(night, at(s)); err != nil || got != want {
			t.Errorf("%s: %v %v, want %v", s, got, err, want)
		}
	}
	// Next from a Thursday: Saturday 22:00 CET with a 90 min margin (R110: wua.install).
	s, e, err := Next([][]payload.Window{{night}}, at("2026-11-19T10:00:00Z"), 5400, 7*86400)
	if err != nil || s != at("2026-11-21T21:00:00Z") || e != at("2026-11-22T01:00:00Z") {
		t.Fatalf("next: %v %v %v", time.Unix(s, 0).UTC(), time.Unix(e, 0).UTC(), err)
	}
	// Inside with enough left: now. With too little left (Sun 01:00 CET, 60 min left < 90): the next Saturday.
	if s, _, _ := Next([][]payload.Window{{night}}, at("2026-11-21T22:00:00Z"), 5400, 7*86400); s != at("2026-11-21T22:00:00Z") {
		t.Fatalf("inside: %v", time.Unix(s, 0).UTC())
	}
	if s, _, _ := Next([][]payload.Window{{night}}, at("2026-11-22T00:00:00Z"), 5400, 7*86400); s != at("2026-11-28T21:00:00Z") {
		t.Fatalf("too little left: %v", time.Unix(s, 0).UTC())
	}
	// Two classes: the intersection.
	if s, _, err := Next([][]payload.Window{{always}, {night}}, at("2026-11-19T10:00:00Z"), 600, 7*86400); err != nil || s != at("2026-11-21T21:00:00Z") {
		t.Fatalf("two classes: %v %v", time.Unix(s, 0).UTC(), err)
	}
	if _, _, err := Next([][]payload.Window{{night}}, at("2026-11-19T10:00:00Z"), 5400, 86400); err != ErrNone {
		t.Fatalf("horizon: %v", err)
	}
}
