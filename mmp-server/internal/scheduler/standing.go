// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package scheduler

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"mmp/common/payload"
	"mmp/common/standing"
	"mmp/server/internal/db"
	"mmp/server/internal/standingstore"
)

// Target is a device a schedule plans jobs for.
type Target struct {
	DeviceID, Host string
	Classes        []string
}

// CheckStanding says why the schedule's standing approval would refuse its jobs, one reason per problem (none = it
// would not): it isn't active, doesn't cover the task version, a parameter is outside its constraints, a device isn't
// covered, the schedule runs more often per day than its quota, or the windows it names exclude the schedule's.
// The standing approval is checked again when each job is created; this is for showing the problem when the
// schedule is saved. Put doesn't refuse on it: a schedule may be made before its standing approval is signed.
func CheckStanding(ctx context.Context, q db.Querier, s Schedule, task *payload.Task, targets []Target, now int64) []string {
	if s.StandingID == "" {
		return nil
	}
	r, err := standingstore.Active(ctx, q, s.StandingID)
	if err != nil {
		var re *standingstore.RefusedError
		if errors.As(err, &re) {
			return []string{fmt.Sprintf("the standing approval isn't usable: %v", re.Err)}
		}
		return []string{fmt.Sprintf("the standing approval isn't usable: %v", err)}
	}
	sa := &r.SA
	var out []string
	ent, ok := standing.Entry(sa, task.TaskID, s.TaskDigest)
	if !ok {
		out = append(out, fmt.Sprintf("the standing approval doesn't cover this version of %s", task.TaskID))
	} else if p, err := CheckParams(task, s.Params); err == nil {
		if err := standing.CheckValues(ent.ParamConstraints, p); err != nil {
			out = append(out, err.Error())
		}
	}
	for _, t := range targets {
		if !standing.Covers(sa, t.DeviceID, t.Classes) {
			out = append(out, fmt.Sprintf("the standing approval doesn't cover the device %s", t.Host))
		}
	}
	if len(sa.WindowIDs) > 0 && !slices.Contains(sa.WindowIDs, s.WindowID) {
		out = append(out, fmt.Sprintf("the standing approval only allows jobs starting inside the windows %v: choose one of them", sa.WindowIDs))
	}
	if rr, err := ParseRRule(s.RRule); err == nil {
		if loc, err := time.LoadLocation(s.TZ); err == nil {
			perDay := map[string]int64{}
			var most int64
			for _, o := range rr.Occurrences(loc, now, now+31*86400) {
				d := standing.Day(o)
				if perDay[d]++; perDay[d] > most {
					most = perDay[d]
				}
			}
			if most > sa.MaxJobsPerDevicePerDay {
				out = append(out, fmt.Sprintf("the schedule runs up to %d times a day on a device, the standing approval allows %d per device per UTC day",
					most, sa.MaxJobsPerDevicePerDay))
			}
		}
	}
	return out
}
