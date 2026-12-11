// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package standingwatch watches the standing approvals that schedules and rollouts depend on (docs/standing-renewal.md).
// Every pass of the worker it
//
//  1. hands over: when a renewal (standingstore.Renew) is active and valid, each schedule and running rollout that
//     uses the approval it renews moves to the renewal (schedule.standing_moved / rollout.standing_moved, actor
//     server) if the renewal covers it, else stays and gets the alert standing_handover_blocked;
//  2. raises standing_expiring (warning) for an active approval that ends within standing_warn_days and has no active
//     renewal, and standing_expired (high) for one that has ended while a schedule or rollout still uses it;
//  3. resolves each alert whose condition is gone (renewed, revoked, moved, deleted).
//
// One alert per (kind, object): the object is the standing approval (for the handover alert the schedule or rollout
// and the renewal). An alert that was resolved and whose condition comes back (the renewal was revoked) is reopened
// and mailed again.
package standingwatch

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"strings"
	"time"

	"mmp/common/canon"
	"mmp/common/payload"
	"mmp/common/standing"
	"mmp/server/internal/alerts"
	"mmp/server/internal/audit"
	"mmp/server/internal/db"
	"mmp/server/internal/scheduler"
	"mmp/server/internal/standingstore"
)

// Alert kinds of this package.
const (
	AlertExpiring      = "standing_expiring"         // warning
	AlertExpired       = "standing_expired"          // high
	AlertHandoverBlock = "standing_handover_blocked" // high

	sevExpiring, sevExpired, sevBlocked = "warning", "high", "high"
	actorServer                         = "server"
)

// Watcher is the worker's pass over the standing approvals.
type Watcher struct {
	DB  *sql.DB
	Now func() time.Time
	Log *log.Logger
}

// Result counts what a pass did.
type Result struct{ Raised, Resolved, Moved, Blocked int }

func (r Result) String() string {
	return fmt.Sprintf("%d alerts raised, %d resolved, %d schedules/rollouts moved to a renewal, %d not moved", r.Raised, r.Resolved, r.Moved, r.Blocked)
}

type want struct {
	severity string
	data     map[string]any
}

type key struct{ kind, ref string }

type user struct{ ID, Name, Kind string } // a schedule or rollout that uses an approval

func utc(t int64) string { return time.Unix(t, 0).UTC().Format("2006-01-02 15:04 UTC") }

// Tick runs one pass.
func (w *Watcher) Tick(ctx context.Context) (Result, error) {
	var res Result
	now := w.Now().Unix()
	rows, err := (&standingstore.Store{DB: w.DB}).List(ctx)
	if err != nil {
		return res, err
	}
	byID := map[string]*standingstore.Row{}
	for _, r := range rows {
		byID[r.StandingID] = r
	}
	revoked := map[string]bool{}
	rr, err := w.DB.QueryContext(ctx, "SELECT ref FROM revoked WHERE kind = 'standing_id'")
	if err != nil {
		return res, err
	}
	for rr.Next() {
		var ref string
		rr.Scan(&ref)
		revoked[ref] = true
	}
	rr.Close()
	live := func(r *standingstore.Row) bool { return r.State == "active" && !revoked[r.StandingID] }
	wanted := map[key]want{}

	// 1. hand-over
	for _, nr := range rows {
		if nr.Renews == "" || !live(nr) || now < nr.SA.ValidFrom || now > nr.SA.ValidUntil {
			continue
		}
		old := byID[nr.Renews]
		if old == nil || old.State == "revoked" || revoked[old.StandingID] {
			continue // a revoked approval stays stopped: revoking it was a decision
		}
		if err := w.handOver(ctx, old, nr, now, wanted, &res); err != nil {
			return res, err
		}
	}

	// 2. the alerts for what is left
	warn, err := WarnDays(ctx, w.DB)
	if err != nil {
		return res, err
	}
	users, err := w.users(ctx)
	if err != nil {
		return res, err
	}
	for _, r := range rows {
		if !live(r) {
			continue
		}
		succ := w.successor(rows, revoked, r.StandingID)
		// A renewal that is signed counts as renewed also while it isn't valid yet: it starts before this one ends.
		renewed := succ != nil && succ.State == "active"
		switch {
		case now >= r.SA.ValidFrom && now <= r.SA.ValidUntil && r.SA.ValidUntil-now <= warn*86400 && !renewed:
			text, data := describe(r, users[r.StandingID], succ, now, "expires "+utc(r.SA.ValidUntil)+" ("+inDays(r.SA.ValidUntil-now)+")")
			data["text"], data["valid_until"], data["warn_days"] = text, r.SA.ValidUntil, warn
			wanted[key{AlertExpiring, r.StandingID}] = want{sevExpiring, data}
		case now > r.SA.ValidUntil && len(users[r.StandingID]) > 0:
			text, data := describe(r, users[r.StandingID], succ, now, "expired "+utc(r.SA.ValidUntil)+"; what uses it creates no jobs")
			data["text"], data["valid_until"] = text, r.SA.ValidUntil
			wanted[key{AlertExpired, r.StandingID}] = want{sevExpired, data}
		}
	}
	if err := w.reconcile(ctx, wanted, &res); err != nil {
		return res, err
	}
	return res, nil
}

// successor is the newest renewal of id that isn't revoked (rows are newest first).
func (w *Watcher) successor(rows []*standingstore.Row, revoked map[string]bool, id string) *standingstore.Row {
	for _, r := range rows {
		if r.Renews == id && r.State != "revoked" && !revoked[r.StandingID] {
			return r
		}
	}
	return nil
}

func inDays(s int64) string {
	switch {
	case s <= 0:
		return "now"
	case s < 86400:
		return fmt.Sprintf("in %d h", s/3600)
	}
	return fmt.Sprintf("in %d days", (s+43200)/86400)
}

// describe words an alert about an approval: purpose, the event, what uses it and the state of its renewal.
func describe(r *standingstore.Row, users []user, succ *standingstore.Row, now int64, event string) (string, map[string]any) {
	var names []string
	for _, u := range users {
		names = append(names, u.Kind+" "+u.Name)
	}
	used := "not used by any schedule or rollout"
	if len(names) > 0 {
		used = "used by " + strings.Join(names, ", ")
	}
	renewal := fmt.Sprintf("no renewal yet: mmp-admin standing renew %s, or Renew on its page", r.StandingID)
	switch {
	case succ != nil && succ.State == "active" && now < succ.SA.ValidFrom:
		renewal = fmt.Sprintf("renewal %s is signed, starts %s", succ.StandingID, utc(succ.SA.ValidFrom))
	case succ != nil && succ.State == "active":
		renewal = fmt.Sprintf("renewal %s is active", succ.StandingID)
	case succ != nil:
		renewal = fmt.Sprintf("renewal %s is pending signature: mmp-approve approve %s", succ.StandingID, succ.StandingID)
	}
	data := map[string]any{"standing_id": r.StandingID, "purpose": r.SA.Purpose, "used_by": names, "renewal": renewal}
	if succ != nil {
		data["renewal_id"], data["renewal_state"] = succ.StandingID, succ.State
	}
	return fmt.Sprintf("Standing approval %q (%s) %s; %s; %s", r.SA.Purpose, standingstore.ShortID(r.StandingID), event, used, renewal), data
}

// users lists, per standing ID, the schedules (enabled ones, and disabled ones marked) and the active or paused
// rollouts that use it.
func (w *Watcher) users(ctx context.Context) (map[string][]user, error) {
	out := map[string][]user{}
	for _, q := range []struct{ kind, sql string }{
		{"schedule", "SELECT standing_id, schedule_id, name FROM schedules WHERE standing_id IS NOT NULL AND enabled ORDER BY name"},
		{"rollout", "SELECT standing_id, rollout_id, name FROM rollouts WHERE standing_id IS NOT NULL AND state IN ('active', 'paused') ORDER BY created_at"},
	} {
		rows, err := w.DB.QueryContext(ctx, q.sql)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var sid string
			u := user{Kind: q.kind}
			if err := rows.Scan(&sid, &u.ID, &u.Name); err != nil {
				rows.Close()
				return nil, err
			}
			out[sid] = append(out[sid], u)
		}
		rows.Close()
	}
	return out, nil
}

// reconcile raises what is wanted and not open, reopens what was resolved, and resolves the open ones that are no longer wanted.
func (w *Watcher) reconcile(ctx context.Context, wanted map[key]want, res *Result) error {
	rows, err := w.DB.QueryContext(ctx, `SELECT kind, object_ref, state FROM alerts WHERE kind IN (?, ?, ?)`, AlertExpiring, AlertExpired, AlertHandoverBlock)
	if err != nil {
		return err
	}
	have := map[key]string{}
	for rows.Next() {
		var k key
		var st string
		if err := rows.Scan(&k.kind, &k.ref, &st); err != nil {
			rows.Close()
			return err
		}
		have[k] = st
	}
	rows.Close()
	var todo bool
	for k := range wanted {
		todo = todo || have[k] == "" || have[k] == "resolved"
	}
	for k, st := range have {
		_, ok := wanted[k]
		todo = todo || (!ok && st != "resolved")
	}
	if !todo {
		return nil
	}
	tx, err := w.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for k, x := range wanted {
		switch have[k] {
		case "":
			ok, err := alerts.Raise(ctx, tx, k.kind, x.severity, "", k.ref, x.data)
			if err != nil {
				return err
			}
			if ok {
				res.Raised++
			}
		case "resolved": // the condition is back: the same alert is open again and mailed again
			r, err := tx.ExecContext(ctx, "UPDATE alerts SET state = 'open', notified_at = NULL WHERE kind = ? AND object_ref = ? AND state = 'resolved'", k.kind, k.ref)
			if err != nil {
				return err
			}
			if n, _ := r.RowsAffected(); n > 0 {
				res.Raised++
			}
		}
	}
	for k, st := range have {
		if _, ok := wanted[k]; ok || st == "resolved" {
			continue
		}
		r, err := tx.ExecContext(ctx, "UPDATE alerts SET state = 'resolved' WHERE kind = ? AND object_ref = ? AND state <> 'resolved'", k.kind, k.ref)
		if err != nil {
			return err
		}
		n, _ := r.RowsAffected()
		res.Resolved += int(n)
	}
	return tx.Commit()
}

// ---- hand-over

func (w *Watcher) task(ctx context.Context, digest string) (*payload.Task, error) {
	var env []byte
	if err := w.DB.QueryRowContext(ctx, "SELECT envelope FROM catalog_items WHERE digest = ? AND kind = 'TASK'", digest).Scan(&env); err != nil {
		return nil, fmt.Errorf("task %s isn't imported", digest)
	}
	var t payload.Task
	return &t, db.PayloadOf(env, &t)
}

func (w *Watcher) classes(ctx context.Context, id string) (*scheduler.Target, error) {
	d, err := db.GetDevice(ctx, w.DB, id)
	if err != nil {
		return nil, err
	}
	var host sql.NullString
	w.DB.QueryRowContext(ctx, "SELECT hostname_reported FROM devices WHERE device_id = ?", id).Scan(&host)
	h := host.String
	if h == "" {
		h = id
	}
	return &scheduler.Target{DeviceID: id, Host: h, Classes: d.Classes}, nil
}

// handOver moves the schedules and rollouts that use old to nr, where nr covers them; each other one gets a
// handover-blocked entry in wanted with the reasons.
func (w *Watcher) handOver(ctx context.Context, old, nr *standingstore.Row, now int64, wanted map[key]want, res *Result) error {
	ss, err := scheduler.List(ctx, w.DB)
	if err != nil {
		return err
	}
	block := func(kind, id, name string, why []string) {
		res.Blocked++
		text := fmt.Sprintf("%s %s stays on standing approval %s: the renewal %s doesn't cover it (%s)", kind, name, standingstore.ShortID(old.StandingID),
			standingstore.ShortID(nr.StandingID), strings.Join(why, "; "))
		wanted[key{AlertHandoverBlock, kind + ":" + id + ":standing:" + nr.StandingID}] = want{sevBlocked, map[string]any{
			"text": text, "old": old.StandingID, "new": nr.StandingID, "reasons": why, kind + "_id": id, "name": name}}
	}
	for _, s := range ss {
		if s.StandingID != old.StandingID {
			continue
		}
		var why []string
		task, err := w.task(ctx, s.TaskDigest)
		if err != nil {
			why = []string{err.Error()}
		} else {
			var targets []scheduler.Target
			planned, err := scheduler.Planned(ctx, w.DB, s)
			if err != nil {
				return err
			}
			for _, id := range planned {
				if t, err := w.classes(ctx, id); err == nil {
					targets = append(targets, *t)
				}
			}
			s2 := s
			s2.StandingID = nr.StandingID
			why = scheduler.CheckStanding(ctx, w.DB, s2, task, targets, now)
		}
		if len(why) > 0 {
			block("schedule", s.ID, s.Name, why)
			continue
		}
		moved, err := w.move(ctx, "schedules", "schedule_id", "schedule.standing_moved", s.ID, s.Name, old.StandingID, nr.StandingID, "")
		if err != nil {
			return err
		}
		if moved {
			res.Moved++
		}
	}
	rows, err := w.DB.QueryContext(ctx, "SELECT rollout_id, name, task_digest, params FROM rollouts WHERE standing_id = ? AND state IN ('active', 'paused') AND auth_mode = 'standing'", old.StandingID)
	if err != nil {
		return err
	}
	type ro struct {
		id, name, digest string
		params           []byte
	}
	var ros []ro
	for rows.Next() {
		var r ro
		if err := rows.Scan(&r.id, &r.name, &r.digest, &r.params); err != nil {
			rows.Close()
			return err
		}
		ros = append(ros, r)
	}
	rows.Close()
	for _, r := range ros {
		var why []string
		task, err := w.task(ctx, r.digest)
		if err != nil {
			why = []string{err.Error()}
		} else if ent, ok := standing.Entry(&nr.SA, task.TaskID, r.digest); !ok {
			why = []string{fmt.Sprintf("the standing approval doesn't cover this version of %s", task.TaskID)}
		} else {
			var p map[string]any
			if canon.Decode(r.params, &p) == nil {
				if err := standing.CheckValues(ent.ParamConstraints, p); err != nil {
					why = append(why, err.Error())
				}
			}
			dr, err := w.DB.QueryContext(ctx, "SELECT device_id FROM rollout_devices WHERE rollout_id = ? ORDER BY device_id", r.id)
			if err != nil {
				return err
			}
			var devs []string
			for dr.Next() {
				var d string
				dr.Scan(&d)
				devs = append(devs, d)
			}
			dr.Close()
			for _, d := range devs {
				if t, err := w.classes(ctx, d); err == nil && !standing.Covers(&nr.SA, t.DeviceID, t.Classes) {
					why = append(why, fmt.Sprintf("the standing approval doesn't cover the device %s", t.Host))
				}
			}
		}
		if len(why) > 0 {
			block("rollout", r.id, r.name, why)
			continue
		}
		moved, err := w.move(ctx, "rollouts", "rollout_id", "rollout.standing_moved", r.id, r.name, old.StandingID, nr.StandingID, "AND state IN ('active', 'paused')")
		if err != nil {
			return err
		}
		if moved {
			res.Moved++
		}
	}
	return nil
}

// move points one schedule or rollout from old to nr (only if it still uses old) and audits it, actor server.
func (w *Watcher) move(ctx context.Context, table, idCol, action, id, name, oldID, newID, extra string) (bool, error) {
	moved := false
	err := db.Tx(ctx, w.DB, func(tx *sql.Tx) error {
		r, err := tx.ExecContext(ctx, "UPDATE "+table+" SET standing_id = ? WHERE "+idCol+" = ? AND standing_id = ? "+extra, newID, id, oldID)
		if err != nil {
			return err
		}
		if n, _ := r.RowsAffected(); n == 0 {
			return nil
		}
		moved = true
		return audit.Append(ctx, tx, actorServer, action, id, map[string]any{"name": name, "old": oldID, "new": newID})
	})
	if moved && w.Log != nil {
		w.Log.Printf("standing approval %s replaced by %s: %s %s moved", oldID, newID, strings.TrimSuffix(table, "s"), name)
	}
	return moved, err
}
