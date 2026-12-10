// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package scheduler

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// RRule is the RFC 5545 subset of LLD Server 9.1: FREQ=DAILY|WEEKLY|MONTHLY, BYDAY, BYMONTHDAY, BYHOUR and BYMINUTE
// (default 0). WEEKLY needs BYDAY; MONTHLY needs either BYDAY with an ordinal (2TU = the second Tuesday, -1FR = the
// last Friday) or BYMONTHDAY (1 to 31, or -1 to -31 counted from the end of the month: -1 is the last day); the two
// together are refused. A BYMONTHDAY that a month doesn't have (31 in April, 29 to 31 in February, -31 in a 30-day
// month) gives no occurrence in that month: RFC 5545 skips it, it doesn't move to another day.
// BYHOUR defaults to 0. INTERVAL, COUNT and UNTIL aren't supported.
type RRule struct {
	Freq      string
	Days      []byDay
	MonthDays []int // MONTHLY only: 1..31 ascending, then -1..-31 (-1 first); never together with Days
	Hours     []int
	Minutes   []int
}

type byDay struct {
	N   int // 0 = every such weekday (DAILY/WEEKLY); 1..5 or -1..-5 for MONTHLY
	Day time.Weekday
}

var wd = map[string]time.Weekday{"SU": time.Sunday, "MO": time.Monday, "TU": time.Tuesday, "WE": time.Wednesday,
	"TH": time.Thursday, "FR": time.Friday, "SA": time.Saturday}

// ParseRRule parses the subset; anything else is an error.
func ParseRRule(s string) (*RRule, error) {
	r := &RRule{}
	seen := map[string]bool{}
	for _, part := range strings.Split(strings.TrimPrefix(strings.TrimSpace(s), "RRULE:"), ";") {
		k, v, ok := strings.Cut(part, "=")
		if !ok || seen[k] {
			return nil, fmt.Errorf("rrule: %q", part)
		}
		seen[k] = true
		switch k {
		case "FREQ":
			if v != "DAILY" && v != "WEEKLY" && v != "MONTHLY" {
				return nil, fmt.Errorf("rrule: FREQ %s (DAILY, WEEKLY or MONTHLY)", v)
			}
			r.Freq = v
		case "BYDAY":
			for _, d := range strings.Split(v, ",") {
				if len(d) < 2 {
					return nil, fmt.Errorf("rrule: BYDAY %q", d)
				}
				day, ok := wd[d[len(d)-2:]]
				if !ok {
					return nil, fmt.Errorf("rrule: BYDAY %q", d)
				}
				n := 0
				if p := d[:len(d)-2]; p != "" {
					var err error
					if n, err = strconv.Atoi(p); err != nil || n == 0 || n < -5 || n > 5 {
						return nil, fmt.Errorf("rrule: BYDAY ordinal %q", d)
					}
				}
				r.Days = append(r.Days, byDay{n, day})
			}
		case "BYMONTHDAY":
			for _, x := range strings.Split(v, ",") {
				n, err := strconv.Atoi(x)
				if err != nil || n == 0 || n < -31 || n > 31 {
					return nil, fmt.Errorf("rrule: BYMONTHDAY %q (1 to 31, or -1 to -31 from the end of the month)", x)
				}
				if !slices.Contains(r.MonthDays, n) {
					r.MonthDays = append(r.MonthDays, n)
				}
			}
		case "BYHOUR", "BYMINUTE":
			lim := 23
			if k == "BYMINUTE" {
				lim = 59
			}
			for _, x := range strings.Split(v, ",") {
				n, err := strconv.Atoi(x)
				if err != nil || n < 0 || n > lim {
					return nil, fmt.Errorf("rrule: %s %q", k, x)
				}
				if k == "BYHOUR" {
					r.Hours = append(r.Hours, n)
				} else {
					r.Minutes = append(r.Minutes, n)
				}
			}
		default:
			return nil, fmt.Errorf("rrule: %s isn't in the supported subset (FREQ, BYDAY, BYMONTHDAY, BYHOUR, BYMINUTE)", k)
		}
	}
	if r.Freq == "" {
		return nil, fmt.Errorf("rrule: FREQ missing")
	}
	if len(r.MonthDays) > 0 {
		switch {
		case r.Freq != "MONTHLY":
			return nil, fmt.Errorf("rrule: BYMONTHDAY goes with FREQ=MONTHLY")
		case len(r.Days) > 0:
			return nil, fmt.Errorf("rrule: BYMONTHDAY together with BYDAY isn't supported: use one or the other")
		}
		sort.Slice(r.MonthDays, func(i, j int) bool {
			a, b := r.MonthDays[i], r.MonthDays[j]
			if (a > 0) != (b > 0) {
				return a > 0
			}
			if a > 0 {
				return a < b
			}
			return a > b
		})
	}
	for _, d := range r.Days {
		if (d.N != 0) != (r.Freq == "MONTHLY") {
			return nil, fmt.Errorf("rrule: an ordinal BYDAY (2TU) goes with FREQ=MONTHLY, and MONTHLY needs one")
		}
	}
	if r.Freq == "WEEKLY" && len(r.Days) == 0 {
		return nil, fmt.Errorf("rrule: FREQ=WEEKLY needs BYDAY")
	}
	if r.Freq == "MONTHLY" && len(r.Days) == 0 && len(r.MonthDays) == 0 {
		return nil, fmt.Errorf("rrule: FREQ=MONTHLY needs BYDAY with an ordinal (2TU) or BYMONTHDAY")
	}
	if len(r.Hours) == 0 {
		r.Hours = []int{0}
	}
	if len(r.Minutes) == 0 {
		r.Minutes = []int{0}
	}
	sort.Ints(r.Hours)
	sort.Ints(r.Minutes)
	return r, nil
}

// dayMatches reports whether the local date is an occurrence day.
func (r *RRule) dayMatches(t time.Time) bool {
	switch r.Freq {
	case "DAILY":
		return len(r.Days) == 0 || slices.ContainsFunc(r.Days, func(d byDay) bool { return d.Day == t.Weekday() })
	case "WEEKLY":
		return slices.ContainsFunc(r.Days, func(d byDay) bool { return d.Day == t.Weekday() })
	}
	last := time.Date(t.Year(), t.Month()+1, 0, 0, 0, 0, 0, t.Location()).Day()
	for _, md := range r.MonthDays {
		// A day the month doesn't have never matches: 31 in April, -31 in a 30-day month (last+md+1 < 1).
		if md > 0 && md == t.Day() || md < 0 && last+md+1 == t.Day() {
			return true
		}
	}
	for _, d := range r.Days {
		if d.Day != t.Weekday() {
			continue
		}
		if d.N > 0 && (t.Day()-1)/7+1 == d.N || d.N < 0 && (last-t.Day())/7+1 == -d.N {
			return true
		}
	}
	return false
}

// Occurrences lists the occurrences in [from, to] (Unix seconds) in time zone loc, in order.
func (r *RRule) Occurrences(loc *time.Location, from, to int64) []int64 {
	var out []int64
	start := time.Unix(from, 0).In(loc)
	day := time.Date(start.Year(), start.Month(), start.Day(), 0, 0, 0, 0, loc)
	for ; day.Unix() <= to; day = day.AddDate(0, 0, 1) {
		if !r.dayMatches(day) {
			continue
		}
		for _, h := range r.Hours {
			for _, m := range r.Minutes {
				t := time.Date(day.Year(), day.Month(), day.Day(), h, m, 0, 0, loc)
				if t.Hour() != h || t.Minute() != m { // the clock skipped this time (DST)
					continue
				}
				if u := t.Unix(); u >= from && u <= to {
					out = append(out, u)
				}
			}
		}
	}
	return out
}

var dayName = map[time.Weekday]string{time.Sunday: "Sun", time.Monday: "Mon", time.Tuesday: "Tue", time.Wednesday: "Wed",
	time.Thursday: "Thu", time.Friday: "Fri", time.Saturday: "Sat"}

func ordinal(n int) string {
	switch n {
	case 1:
		return "1st"
	case 2:
		return "2nd"
	case 3:
		return "3rd"
	case -1:
		return "last"
	}
	if n < 0 {
		return fmt.Sprintf("%dth-last", -n)
	}
	return fmt.Sprintf("%dth", n)
}

// Describe is the rule in words, e.g. "daily at 02:10", "weekly on Mon, Thu at 07:20 and 19:20",
// "monthly on the 2nd Tue at 03:00" (N298).
func (r *RRule) Describe() string {
	var times []string
	for _, h := range r.Hours {
		for _, m := range r.Minutes {
			times = append(times, fmt.Sprintf("%02d:%02d", h, m))
		}
	}
	at := "at " + strings.Join(times, ", ")
	if len(times) > 1 {
		at = "at " + strings.Join(times[:len(times)-1], ", ") + " and " + times[len(times)-1]
	}
	if len(r.MonthDays) > 0 {
		return "monthly on " + describeMonthDays(r.MonthDays) + " " + at
	}
	var days []string
	for _, d := range r.Days {
		if d.N != 0 {
			days = append(days, "the "+ordinal(d.N)+" "+dayName[d.Day])
		} else {
			days = append(days, dayName[d.Day])
		}
	}
	switch {
	case r.Freq == "DAILY" && len(days) == 0:
		return "daily " + at
	case r.Freq == "DAILY":
		return "daily on " + strings.Join(days, ", ") + " " + at
	case r.Freq == "WEEKLY":
		return "weekly on " + strings.Join(days, ", ") + " " + at
	}
	return "monthly on " + strings.Join(days, ", ") + " " + at
}

// describeMonthDays: "day 15", "days 1 and 15", "the last day", "day 1 and the last day", "the 3rd to last day".
func describeMonthDays(mds []int) string {
	var pos, items []string
	for _, n := range mds {
		if n > 0 {
			pos = append(pos, strconv.Itoa(n))
		}
	}
	if len(pos) == 1 {
		items = append(items, "day "+pos[0])
	} else if len(pos) > 1 {
		items = append(items, "days "+strings.Join(pos[:len(pos)-1], ", ")+" and "+pos[len(pos)-1])
	}
	for _, n := range mds {
		switch {
		case n == -1:
			items = append(items, "the last day")
		case n < -1:
			items = append(items, "the "+nth(-n)+" to last day")
		}
	}
	if len(items) <= 2 {
		return strings.Join(items, " and ")
	}
	return strings.Join(items[:len(items)-1], ", ") + " and " + items[len(items)-1]
}

// nth writes 2 as 2nd, 11 as 11th, 22 as 22nd.
func nth(n int) string {
	suf := "th"
	if n%100 < 11 || n%100 > 13 {
		switch n % 10 {
		case 1:
			suf = "st"
		case 2:
			suf = "nd"
		case 3:
			suf = "rd"
		}
	}
	return strconv.Itoa(n) + suf
}
