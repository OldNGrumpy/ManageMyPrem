// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package window evaluates maintenance windows (LLD Common 5.2): days, start and end as HH:MM in an IANA time zone
// (time/tzdata embedded). A window whose end is at or before its start runs past midnight. A device with several
// classes is inside only when every class has a window that contains the instant (the most restrictive
// combination). The rollout engine plans change/privileged jobs with Next (LLD Server 7.2 D25, R110); the
// executor's enforcement at job start (Common 8 step 6a) is not built yet.
package window

import (
	"errors"
	"fmt"
	"strings"
	"time"
	_ "time/tzdata"

	"mmp/common/payload"
)

var days = map[string]time.Weekday{"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday, "wed": time.Wednesday,
	"thu": time.Thursday, "fri": time.Friday, "sat": time.Saturday}

func hhmm(s string) (int, error) {
	var h, m int
	if _, err := fmt.Sscanf(s, "%d:%d", &h, &m); err != nil || h < 0 || h > 24 || m < 0 || m > 59 || h == 24 && m != 0 {
		return 0, fmt.Errorf("window: time %q", s)
	}
	return h*60 + m, nil
}

// Contains reports whether the instant t (Unix seconds) is inside w.
func Contains(w payload.Window, t int64) (bool, error) {
	loc, err := time.LoadLocation(w.TZ)
	if err != nil {
		return false, err
	}
	start, err := hhmm(w.Start)
	if err != nil {
		return false, err
	}
	end, err := hhmm(w.End)
	if err != nil {
		return false, err
	}
	lt := time.Unix(t, 0).In(loc)
	minute := lt.Hour()*60 + lt.Minute()
	on := func(wd time.Weekday) bool {
		for _, d := range w.Days {
			if days[strings.ToLower(d)] == wd {
				return true
			}
		}
		return false
	}
	if end > start {
		return on(lt.Weekday()) && minute >= start && minute < end, nil
	}
	// Past midnight: the part after start on a listed day, or the part before end on the day after one.
	return on(lt.Weekday()) && minute >= start || on((lt.Weekday()+6)%7) && minute < end, nil
}

// Inside reports whether t is inside the device's effective windows: per class, any of its windows.
func Inside(classes [][]payload.Window, t int64) (bool, error) {
	if len(classes) == 0 {
		return false, nil
	}
	for _, ws := range classes {
		hit := false
		for _, w := range ws {
			ok, err := Contains(w, t)
			if err != nil {
				return false, err
			}
			if ok {
				hit = true
				break
			}
		}
		if !hit {
			return false, nil
		}
	}
	return true, nil
}

// ErrNone: no window occurrence with the margin left within the horizon.
var ErrNone = errors.New("window: no maintenance window with the start margin left within the horizon")

// Next finds the earliest start s >= from (minute steps) such that the device is inside its windows from s for at
// least margin seconds (the start margin of R110; at least one minute), looking ahead at most horizon seconds. It
// returns s and the end of that occurrence.
func Next(classes [][]payload.Window, from, margin, horizon int64) (int64, int64, error) {
	margin = max(margin, 60)
	const step = 60
	runStart := int64(-1)
	for t := from; t <= from+horizon+margin; t += step {
		in, err := Inside(classes, t)
		if err != nil {
			return 0, 0, err
		}
		if !in {
			if runStart >= 0 && t-runStart >= margin {
				return runStart, t, nil
			}
			runStart = -1
			continue
		}
		if runStart < 0 {
			if t > from+horizon {
				break
			}
			runStart = t
		}
	}
	if runStart >= 0 && from+horizon+margin-runStart >= margin {
		return runStart, from + horizon + margin, nil
	}
	return 0, 0, ErrNone
}

// Fits reports whether a job valid from notBefore to notAfter can still start inside the windows with margin seconds
// left, seen at now: an occurrence must start between max(now, notBefore) and notAfter, as the executor's start check
// (Common 8 step 6a, E_START_MARGIN) sees it. It returns that occurrence, or ErrNone. The server refuses to approve
// a change/privileged job that doesn't fit (E_NO_WINDOW, N297).
func Fits(classes [][]payload.Window, now, notBefore, notAfter, margin int64) (int64, int64, error) {
	from := max(now, notBefore)
	if notAfter < from {
		return 0, 0, ErrNone
	}
	return Next(classes, from, margin, notAfter-from)
}

// Plan gives a change/privileged job a validity that reaches a window occurrence with the margin (N297, LLD Server
// 7.2 D25): (notBefore, notBefore+validity) when it already fits; else notBefore stays and not_after moves to cover
// the next occurrence, at most maxValidity after notBefore; else not_before moves to that occurrence's start (with
// the same rule for not_after). The occurrence must start by latestNotBefore (the server's horizon: max_advance_s,
// and approval_max_age_s for approval-mode jobs, D31). ErrNone when there is none.
func Plan(classes [][]payload.Window, notBefore, validity, margin, maxValidity, latestNotBefore int64) (int64, int64, error) {
	if _, _, err := Next(classes, notBefore, margin, validity); err == nil {
		return notBefore, notBefore + validity, nil
	} else if !errors.Is(err, ErrNone) {
		return 0, 0, err
	}
	s, e, err := Next(classes, notBefore, margin, max(latestNotBefore-notBefore, 0))
	if err != nil {
		return 0, 0, err
	}
	if s-notBefore <= maxValidity {
		return notBefore, notBefore + min(maxValidity, max(validity, e-notBefore)), nil
	}
	return s, s + min(maxValidity, max(validity, e-s)), nil
}
