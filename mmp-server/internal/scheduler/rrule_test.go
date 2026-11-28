// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package scheduler

import (
	"testing"
	"time"
)

// LLD Server 9.1: the RRULE subset (FREQ, BYDAY, BYHOUR, BYMINUTE) in an IANA time zone.
func TestRRule(t *testing.T) {
	sto, _ := time.LoadLocation("Europe/Stockholm")
	at := func(s string) int64 { tm, _ := time.ParseInLocation("2006-01-02 15:04", s, sto); return tm.Unix() }
	fmtAll := func(xs []int64) []string {
		var out []string
		for _, x := range xs {
			out = append(out, time.Unix(x, 0).In(sto).Format("2006-01-02 15:04"))
		}
		return out
	}
	cases := []struct {
		rule, from, to string
		want           []string
	}{
		{"FREQ=DAILY;BYHOUR=2", "2026-11-23 00:00", "2026-11-25 23:59", []string{"2026-11-23 02:00", "2026-11-24 02:00", "2026-11-25 02:00"}},
		{"FREQ=DAILY;BYHOUR=2,14;BYMINUTE=30", "2026-11-23 03:00", "2026-11-24 03:00", []string{"2026-11-23 14:30", "2026-11-24 02:30"}},
		{"FREQ=WEEKLY;BYDAY=MO,TH;BYHOUR=3", "2026-11-23 00:00", "2026-11-30 23:59", []string{"2026-11-23 03:00", "2026-11-26 03:00", "2026-11-30 03:00"}},
		// Patch Tuesday + 1 day style: the second Wednesday; and the last Friday of the month.
		{"FREQ=MONTHLY;BYDAY=2WE;BYHOUR=2", "2026-11-01 00:00", "2027-01-31 23:59", []string{"2026-11-11 02:00", "2026-12-09 02:00", "2027-01-13 02:00"}},
		{"FREQ=MONTHLY;BYDAY=-1FR;BYHOUR=22", "2026-11-01 00:00", "2026-12-31 23:59", []string{"2026-11-27 22:00", "2026-12-25 22:00"}},
		// DST: 02:30 doesn't exist on 2027-03-28 in Stockholm; that occurrence is skipped.
		{"FREQ=DAILY;BYHOUR=2;BYMINUTE=30", "2027-03-27 00:00", "2027-03-29 23:59", []string{"2027-03-27 02:30", "2027-03-29 02:30"}},
	}
	for _, c := range cases {
		r, err := ParseRRule(c.rule)
		if err != nil {
			t.Fatalf("%s: %v", c.rule, err)
		}
		got := fmtAll(r.Occurrences(sto, at(c.from), at(c.to)))
		if len(got) != len(c.want) {
			t.Fatalf("%s: %v, want %v", c.rule, got, c.want)
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Fatalf("%s: %v, want %v", c.rule, got, c.want)
			}
		}
	}
	for _, bad := range []string{"", "FREQ=HOURLY", "FREQ=WEEKLY", "FREQ=MONTHLY;BYDAY=TU", "FREQ=DAILY;BYDAY=2TU", "FREQ=DAILY;INTERVAL=2",
		"FREQ=DAILY;BYHOUR=24", "FREQ=DAILY;BYMINUTE=60", "FREQ=MONTHLY;BYDAY=6MO", "FREQ=DAILY;FREQ=WEEKLY"} {
		if _, err := ParseRRule(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestDescribe(t *testing.T) {
	for in, want := range map[string]string{
		"FREQ=DAILY;BYHOUR=2;BYMINUTE=10":                 "daily at 02:10",
		"FREQ=WEEKLY;BYDAY=MO,TH;BYHOUR=7,19;BYMINUTE=20": "weekly on Mon, Thu at 07:20 and 19:20",
		"FREQ=MONTHLY;BYDAY=2TU;BYHOUR=3":                 "monthly on the 2nd Tue at 03:00",
		"FREQ=MONTHLY;BYDAY=-1FR":                         "monthly on the last Fri at 00:00",
		"FREQ=DAILY;BYDAY=SA,SU;BYHOUR=9":                 "daily on Sat, Sun at 09:00",
	} {
		r, err := ParseRRule(in)
		if err != nil || r.Describe() != want {
			t.Errorf("%s: %q %v, want %q", in, r.Describe(), err, want)
		}
	}
}
