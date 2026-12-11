// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package notify

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	_ "time/tzdata" // zone names work on a server without zoneinfo

	"mmp/server/internal/audit"
	"mmp/server/internal/db"
)

// The patch-summary schedule is four server options (like patchstate's), set in the GUI and audited as option.set:
// OptSummarySchedule (off, daily, weekly; default weekly), OptSummaryWeekday (monday..sunday; default monday),
// OptSummaryHour (0..23; default 7) and OptSummaryZone (an IANA zone name; default: the config's time_zone, UTC when none).
const (
	OptSummarySchedule = "summary_schedule"
	OptSummaryWeekday  = "summary_weekday"
	OptSummaryHour     = "summary_hour"
	OptSummaryZone     = "summary_tz"
)

// Schedule modes.
const (
	ModeOff    = "off"
	ModeDaily  = "daily"
	ModeWeekly = "weekly"
)

// Modes lists the modes for the GUI.
var Modes = []string{ModeOff, ModeDaily, ModeWeekly}

// Weekdays are the names stored and shown, Monday first.
var Weekdays = []string{"monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"}

// CatchUp is how late after its slot a summary is still sent (the worker was down or the mail server unreachable at the
// slot); later than this the slot is skipped.
const CatchUp = 6 * time.Hour

// Errors of the schedule (texts are safe to show).
var (
	ErrMode    = errors.New("notify: the summary schedule is off, daily or weekly")
	ErrWeekday = errors.New("notify: the weekday is monday to sunday")
	ErrHour    = errors.New("notify: the hour is 0 to 23")
	ErrZone    = errors.New("notify: the time zone is not a known IANA zone name (for example Europe/Stockholm or UTC)")
)

// Schedule is when the patch summary goes out.
type Schedule struct {
	Mode    string // off, daily, weekly
	Weekday string // weekly: monday..sunday
	Hour    int    // local hour of the zone, 0..23
	Zone    string // IANA name
}

// DefaultSchedule is weekly, Monday 07:00 in the zone of the server (UTC until SetServerZone is called).
var DefaultSchedule = Schedule{Mode: ModeWeekly, Weekday: "monday", Hour: 7, Zone: "UTC"}

var serverZone atomic.Value // string: the config's time_zone

// SetServerZone sets the zone that summary_tz has when it was never set (the config's time_zone). A name that isn't
// a zone is ignored, so the default stays UTC.
func SetServerZone(name string) {
	if _, err := time.LoadLocation(name); err == nil && name != "" && name != "Local" {
		serverZone.Store(name)
	}
}

// ServerZone is the zone summary_tz defaults to: the config's time_zone, UTC when none was set.
func ServerZone() string {
	if z, ok := serverZone.Load().(string); ok && z != "" {
		return z
	}
	return "UTC"
}

func weekdayOf(name string) (time.Weekday, bool) {
	for i, n := range Weekdays {
		if n == name {
			return time.Weekday((i + 1) % 7), true
		}
	}
	return 0, false
}

// Check validates the schedule and cleans the zone name.
func (sc *Schedule) Check() error {
	sc.Mode, sc.Weekday, sc.Zone = strings.ToLower(strings.TrimSpace(sc.Mode)), strings.ToLower(strings.TrimSpace(sc.Weekday)), strings.TrimSpace(sc.Zone)
	switch sc.Mode {
	case ModeOff, ModeDaily, ModeWeekly:
	default:
		return ErrMode
	}
	if _, ok := weekdayOf(sc.Weekday); !ok {
		return ErrWeekday
	}
	if sc.Hour < 0 || sc.Hour > 23 {
		return ErrHour
	}
	if sc.Zone == "" || len(sc.Zone) > 64 || sc.Zone == "Local" {
		return ErrZone
	}
	if _, err := time.LoadLocation(sc.Zone); err != nil {
		return ErrZone
	}
	return nil
}

func (sc Schedule) loc() *time.Location {
	l, err := time.LoadLocation(sc.Zone)
	if err != nil {
		return time.UTC
	}
	return l
}

// slotOn is the slot of the local calendar day y-m-d (a time that doesn't exist that day, the hour skipped by a clock
// change, is the same wall time one hour later, as time.Date puts it).
func (sc Schedule) slotOn(loc *time.Location, y int, m time.Month, d int) time.Time {
	return time.Date(y, m, d, sc.Hour, 0, 0, 0, loc).UTC()
}

// Latest returns the newest slot at or before now; ok false when the schedule is off.
func (sc Schedule) Latest(now time.Time) (time.Time, bool) {
	if sc.Mode == ModeOff {
		return time.Time{}, false
	}
	loc := sc.loc()
	l := now.In(loc)
	wd, _ := weekdayOf(sc.Weekday)
	for back := 0; back <= 8; back++ {
		y, m, d := l.Date()
		day := time.Date(y, m, d-back, 12, 0, 0, 0, loc)
		if sc.Mode == ModeWeekly && day.Weekday() != wd {
			continue
		}
		slot := sc.slotOn(loc, day.Year(), day.Month(), day.Day())
		if !slot.After(now) {
			return slot, true
		}
	}
	return time.Time{}, false
}

// Next returns the first slot after now; ok false when the schedule is off.
func (sc Schedule) Next(now time.Time) (time.Time, bool) {
	if sc.Mode == ModeOff {
		return time.Time{}, false
	}
	loc := sc.loc()
	l := now.In(loc)
	wd, _ := weekdayOf(sc.Weekday)
	for ahead := 0; ahead <= 8; ahead++ {
		y, m, d := l.Date()
		day := time.Date(y, m, d+ahead, 12, 0, 0, 0, loc)
		if sc.Mode == ModeWeekly && day.Weekday() != wd {
			continue
		}
		slot := sc.slotOn(loc, day.Year(), day.Month(), day.Day())
		if slot.After(now) {
			return slot, true
		}
	}
	return time.Time{}, false
}

// Due returns the slot to send now: the latest slot at or before now, if it is not older than CatchUp and not the one
// sent last (last is the zero time when none was).
func (sc Schedule) Due(now, last time.Time) (time.Time, bool) {
	slot, ok := sc.Latest(now)
	if !ok || now.Sub(slot) > CatchUp || !slot.After(last) {
		return time.Time{}, false
	}
	return slot, true
}

// Period is how far back a summary looks: a day for a daily schedule, else a week.
func (sc Schedule) Period() time.Duration {
	if sc.Mode == ModeDaily {
		return 24 * time.Hour
	}
	return 7 * 24 * time.Hour
}

// GetSchedule reads the options; a missing or invalid stored value is the default.
func GetSchedule(ctx context.Context, q db.Querier) (Schedule, error) {
	sc := DefaultSchedule
	sc.Zone = ServerZone() // never set: the server's zone; an explicitly set summary_tz below wins
	rows, err := q.QueryContext(ctx, "SELECT name, value FROM server_options WHERE name IN (?, ?, ?, ?)",
		OptSummarySchedule, OptSummaryWeekday, OptSummaryHour, OptSummaryZone)
	if err != nil {
		return sc, err
	}
	defer rows.Close()
	for rows.Next() {
		var n, v string
		if err := rows.Scan(&n, &v); err != nil {
			return sc, err
		}
		t := sc
		switch n {
		case OptSummarySchedule:
			t.Mode = v
		case OptSummaryWeekday:
			t.Weekday = v
		case OptSummaryHour:
			h, err := strconv.Atoi(v)
			if err != nil {
				continue
			}
			t.Hour = h
		case OptSummaryZone:
			t.Zone = v
		}
		if t.Check() == nil { // one bad stored value leaves that option at its default
			sc = t
		}
	}
	return sc, rows.Err()
}

func (sc Schedule) values() map[string]string {
	return map[string]string{OptSummarySchedule: sc.Mode, OptSummaryWeekday: sc.Weekday, OptSummaryHour: strconv.Itoa(sc.Hour), OptSummaryZone: sc.Zone}
}

// SetSchedule stores the schedule after validation, in one transaction: one option.set audit row (old and new value) per
// option that changed, and, so that changing the schedule never sends a summary for a slot that has passed already, the
// newest slot of the new schedule counts as sent. Nothing changed: nothing written.
func SetSchedule(ctx context.Context, d *sql.DB, actor string, now time.Time, sc Schedule) error {
	if err := sc.Check(); err != nil {
		return err
	}
	return db.Tx(ctx, d, func(tx *sql.Tx) error {
		old, err := GetSchedule(ctx, tx)
		if err != nil {
			return err
		}
		ov, nv := old.values(), sc.values()
		changed := false
		for _, name := range []string{OptSummarySchedule, OptSummaryWeekday, OptSummaryHour, OptSummaryZone} {
			if ov[name] == nv[name] {
				continue
			}
			changed = true
			if _, err := tx.ExecContext(ctx, `INSERT INTO server_options (name, value, updated_by, updated_at) VALUES (?, ?, ?, NOW(6))
				ON DUPLICATE KEY UPDATE value = VALUES(value), updated_by = VALUES(updated_by), updated_at = VALUES(updated_at)`,
				name, nv[name], actor); err != nil {
				return err
			}
			var oldV, newV any = ov[name], nv[name]
			if name == OptSummaryHour {
				oldV, newV = old.Hour, sc.Hour
			}
			if err := audit.Append(ctx, tx, actor, "option.set", name, map[string]any{"old": oldV, "value": newV}); err != nil {
				return err
			}
		}
		if !changed {
			return nil
		}
		if slot, ok := sc.Latest(now); ok {
			return markSlot(ctx, tx, slot, true)
		}
		return nil
	})
}

// markSlot records slot as the last one handled. force moves it back as well (a changed schedule); otherwise it only
// moves forward and reports sql.ErrNoRows when another pass was first.
func markSlot(ctx context.Context, tx *sql.Tx, slot time.Time, force bool) error {
	if _, err := tx.ExecContext(ctx, "INSERT IGNORE INTO notify_state (name, enabled, baseline_alert_id, updated_at) VALUES ('summary', 1, 0, NOW(6))"); err != nil {
		return err
	}
	q := "UPDATE notify_state SET last_slot = ?, updated_at = NOW(6) WHERE name = 'summary'"
	if !force {
		q += " AND (last_slot IS NULL OR last_slot < ?)"
	}
	args := []any{slot}
	if !force {
		args = append(args, slot)
	}
	res, err := tx.ExecContext(ctx, q, args...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 && !force {
		return sql.ErrNoRows
	}
	return nil
}

// LastSlot returns the slot last handled (zero time: none); known is false when the worker has never run the summary
// (no row yet).
func LastSlot(ctx context.Context, q db.Querier) (slot time.Time, known bool, err error) {
	var u sql.NullInt64
	err = q.QueryRowContext(ctx, "SELECT FLOOR(UNIX_TIMESTAMP(last_slot)) FROM notify_state WHERE name = 'summary'").Scan(&u)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	if !u.Valid {
		return time.Time{}, true, nil
	}
	return time.Unix(u.Int64, 0).UTC(), true, nil
}

// String words the schedule for the log and the GUI.
func (sc Schedule) String() string {
	switch sc.Mode {
	case ModeOff:
		return "off"
	case ModeDaily:
		return fmt.Sprintf("daily at %02d:00 %s", sc.Hour, sc.Zone)
	}
	return fmt.Sprintf("weekly on %s at %02d:00 %s", sc.Weekday, sc.Hour, sc.Zone)
}
