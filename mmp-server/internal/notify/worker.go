// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"mmp/server/internal/alerts"
)

// AlertNotifyFailed is the alert raised when a mail is given up. While one is open or acknowledged no other is
// raised; the next mail to the same address that goes through resolves it.
const AlertNotifyFailed = "notify_failed"

// Backoff is the wait after the n-th failed attempt (n = 1..4); after MaxAttempts failures a mail is given up.
var Backoff = []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour}

// MaxAttempts is how many times a mail is tried (the first send and four retries, about 81 minutes).
const MaxAttempts = 5

// Limits of one pass.
const (
	maxAlertsPerPass = 500 // alerts read per pass; the rest come at the next
	maxListed        = 50  // alerts written out in one mail; the rest are counted
	maxSendPerPass   = 100 // mails sent per pass
)

// TickResult is what one pass did.
type TickResult struct {
	Alerts    int // alerts taken (marked notified), mailed or not
	Enqueued  int // mails queued
	Summaries int // patch-summary mails queued
	Sent      int
	Retried   int // failed attempts that will be tried again
	Failed    int // mails given up
}

func (r TickResult) String() string {
	return fmt.Sprintf("%d alerts, %d mails queued, %d sent, %d to retry, %d given up", r.Alerts, r.Enqueued, r.Sent, r.Retried, r.Failed)
}

// Tick is the worker's pass, every minute. Not configured: the baseline follows the newest alert, so nothing raised
// meanwhile is ever mailed. Configured: new alerts go into the outbox (one mail per recipient), then due mails are
// sent.
func (s *Service) Tick(ctx context.Context) (TickResult, error) {
	var r TickResult
	if s.Cfg == nil {
		return r, s.follow(ctx)
	}
	base, err := s.enable(ctx)
	if err != nil {
		return r, err
	}
	if r.Alerts, r.Enqueued, err = s.enqueue(ctx, base); err != nil {
		return r, err
	}
	if r.Summaries, err = s.summaryTick(ctx); err != nil {
		return r, err
	}
	err = s.deliver(ctx, &r)
	return r, err
}

func maxAlert(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}) (int64, error) {
	var m int64
	err := q.QueryRowContext(ctx, "SELECT COALESCE(MAX(alert_id), 0) FROM alerts").Scan(&m)
	return m, err
}

// state reads the notify_state row; ok false when there is none.
func (s *Service) state(ctx context.Context) (enabled bool, base int64, ok bool, err error) {
	err = s.DB.QueryRowContext(ctx, "SELECT enabled, baseline_alert_id FROM notify_state WHERE name = 'alerts'").Scan(&enabled, &base)
	if errors.Is(err, sql.ErrNoRows) {
		return false, 0, false, nil
	}
	return enabled, base, err == nil, err
}

// follow moves the baseline to the newest alert while notifications are off.
func (s *Service) follow(ctx context.Context) error {
	en, base, ok, err := s.state(ctx)
	if err != nil {
		return err
	}
	m, err := maxAlert(ctx, s.DB)
	if err != nil {
		return err
	}
	if !ok {
		_, err = s.DB.ExecContext(ctx, "INSERT INTO notify_state (name, enabled, baseline_alert_id, updated_at) VALUES ('alerts', 0, ?, NOW(6))", m)
		return err
	}
	if en || base < m {
		_, err = s.DB.ExecContext(ctx, "UPDATE notify_state SET enabled = 0, baseline_alert_id = ?, updated_at = NOW(6) WHERE name = 'alerts'", max(base, m))
	}
	return err
}

// enable marks notifications on and returns the baseline: at the very first start, the newest alert (no backlog);
// after a period off, the baseline follow kept (alerts raised while the worker restarted with the new config are
// sent).
func (s *Service) enable(ctx context.Context) (int64, error) {
	en, base, ok, err := s.state(ctx)
	if err != nil {
		return 0, err
	}
	if !ok {
		m, err := maxAlert(ctx, s.DB)
		if err != nil {
			return 0, err
		}
		if _, err := s.DB.ExecContext(ctx, "INSERT INTO notify_state (name, enabled, baseline_alert_id, updated_at) VALUES ('alerts', 1, ?, NOW(6))", m); err != nil {
			return 0, err
		}
		s.logf("notify: e-mail notifications on; alerts after #%d are sent", m)
		return m, nil
	}
	if !en {
		if _, err := s.DB.ExecContext(ctx, "UPDATE notify_state SET enabled = 1, updated_at = NOW(6) WHERE name = 'alerts'"); err != nil {
			return 0, err
		}
		s.logf("notify: e-mail notifications on; alerts after #%d are sent", base)
	}
	return base, nil
}

// alertRow is an alert as the mails show it.
type alertRow struct {
	ID       int64
	Kind     string
	Severity string
	Device   string // host name, else device ID; "" for alerts without a device
	State    string
	Text     string
	Created  time.Time
}

// enqueue takes the alerts not yet notified above the baseline and writes one mail per recipient that wants any of
// them; it marks all of them notified in the same transaction (also those nobody wants and resolved ones).
func (s *Service) enqueue(ctx context.Context, base int64) (taken, queued int, err error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT a.alert_id, a.kind, a.severity, COALESCE(d.hostname_reported, a.device_id, ''), a.state, a.data,
		FLOOR(UNIX_TIMESTAMP(a.created_at)) FROM alerts a LEFT JOIN devices d ON d.device_id = a.device_id
		WHERE a.notified_at IS NULL AND a.alert_id > ? ORDER BY a.alert_id LIMIT ?`, base, maxAlertsPerPass)
	if err != nil {
		return 0, 0, err
	}
	var all []alertRow
	for rows.Next() {
		var a alertRow
		var data string
		var created int64
		if err := rows.Scan(&a.ID, &a.Kind, &a.Severity, &a.Device, &a.State, &data, &created); err != nil {
			rows.Close()
			return 0, 0, err
		}
		a.Created = time.Unix(created, 0).UTC()
		a.Text = alertText(data)
		all = append(all, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, 0, err
	}
	if len(all) == 0 {
		return 0, 0, nil
	}
	recips, err := ListRecipients(ctx, s.DB)
	if err != nil {
		return 0, 0, err
	}
	now := s.now()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()
	for _, rc := range recips {
		if !rc.Enabled {
			continue
		}
		var want []alertRow
		for _, a := range all {
			if a.State == "resolved" { // raised and resolved before the pass: not mailed
				continue
			}
			if SeverityRank(a.Severity) < SeverityRank(rc.MinSeverity) {
				continue
			}
			if len(rc.Kinds) > 0 && !contains(rc.Kinds, a.Kind) {
				continue
			}
			want = append(want, a)
		}
		if len(want) == 0 {
			continue
		}
		subject, body, sev := compose(want, s.GUIURL)
		ids := make([]int64, len(want))
		for i, a := range want {
			ids[i] = a.ID
		}
		idj, _ := json.Marshal(ids)
		if _, err := tx.ExecContext(ctx, `INSERT INTO notify_outbox (recipient_id, address, kind, subject, body, alert_ids, severity, state, attempts,
			next_attempt_at, created_at) VALUES (?, ?, 'alerts', ?, ?, ?, ?, 'queued', 0, ?, ?)`, rc.ID, rc.Address, subject, body, string(idj), sev, now, now); err != nil {
			return 0, 0, err
		}
		queued++
	}
	ids := make([]string, len(all))
	for i, a := range all {
		ids[i] = strconv.FormatInt(a.ID, 10)
	}
	res, err := tx.ExecContext(ctx, "UPDATE alerts SET notified_at = NOW(6) WHERE notified_at IS NULL AND alert_id IN ("+strings.Join(ids, ",")+")")
	if err != nil {
		return 0, 0, err
	}
	if n, _ := res.RowsAffected(); int(n) != len(all) { // another worker took some: leave them to it
		return 0, 0, errors.New("notify: alerts were taken by another pass; trying again next minute")
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	return len(all), queued, nil
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// alertText is the alert's data.text, or its data members as k=v (sorted), one line.
func alertText(data string) string {
	var m map[string]any
	if json.Unmarshal([]byte(data), &m) != nil {
		return ""
	}
	if t, ok := m["text"].(string); ok && t != "" {
		return oneLine(t, 500)
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		v, _ := json.Marshal(m[k])
		parts = append(parts, k+"="+strings.Trim(string(v), `"`))
	}
	return oneLine(strings.Join(parts, ", "), 500)
}

// compose words the mail for some alerts: subject with the count and the highest severity, body with each alert's
// kind, severity, device, text, time (UTC) and GUI link.
func compose(as []alertRow, gui string) (subject, body, severity string) {
	top := as[0].Severity
	for _, a := range as {
		if SeverityRank(a.Severity) > SeverityRank(top) {
			top = a.Severity
		}
	}
	top = headerText(top, 16)
	if len(as) == 1 {
		a := as[0]
		subject = "[MMP] " + top + ": " + headerText(a.Kind, 64)
		if a.Device != "" {
			subject += " on " + headerText(a.Device, 80)
		}
	} else {
		subject = fmt.Sprintf("[MMP] %d alerts, highest %s", len(as), top)
	}
	var b strings.Builder
	if len(as) == 1 {
		b.WriteString("ManageMyPrem raised an alert.\n\n")
	} else {
		fmt.Fprintf(&b, "ManageMyPrem raised %d alerts (highest severity: %s).\n\n", len(as), top)
	}
	for i, a := range as {
		if i == maxListed {
			fmt.Fprintf(&b, "... and %d more.\n\n", len(as)-maxListed)
			break
		}
		fmt.Fprintf(&b, "[%s] %s\n", oneLine(a.Severity, 16), oneLine(a.Kind, 64))
		if a.Device != "" {
			fmt.Fprintf(&b, "  Device: %s\n", oneLine(a.Device, 128))
		}
		if a.Text != "" {
			fmt.Fprintf(&b, "  %s\n", a.Text)
		}
		fmt.Fprintf(&b, "  Raised: %s (alert #%d)\n", a.Created.Format("2006-01-02 15:04 UTC"), a.ID)
		if gui != "" {
			fmt.Fprintf(&b, "  %s/alerts#alert-%d\n", gui, a.ID)
		}
		b.WriteString("\n")
	}
	b.WriteString("-- \nSent by ManageMyPrem. Who gets which alerts is set in the GUI.\n")
	if gui != "" {
		b.WriteString("All alerts: " + gui + "/alerts\n")
	}
	return subject, b.String(), top
}

// transportWide reports whether a failure is about the server or the config rather than this one mail: then the
// pass stops, so a dead server costs one timeout per minute and not one per queued mail.
func transportWide(err error) bool {
	switch errCode(err) {
	case CodeRecipient, CodeInvalidAddress, CodeMessage:
		return false
	}
	return true
}

// deliver sends the due mails.
func (s *Service) deliver(ctx context.Context, r *TickResult) error {
	now := s.now()
	rows, err := s.DB.QueryContext(ctx, `SELECT mail_id, address, subject, body, attempts FROM notify_outbox
		WHERE state = 'queued' AND next_attempt_at <= ? ORDER BY mail_id LIMIT ?`, now, maxSendPerPass)
	if err != nil {
		return err
	}
	type due struct {
		id                  int64
		addr, subject, body string
		attempts            int
	}
	var ds []due
	for rows.Next() {
		var d due
		if err := rows.Scan(&d.id, &d.addr, &d.subject, &d.body, &d.attempts); err != nil {
			rows.Close()
			return err
		}
		ds = append(ds, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	// fail records a failed attempt of one mail: retry later, or give up (permanent, or the last attempt).
	fail := func(d due, err error) error {
		attempts := d.attempts + 1
		text := errText(err)
		var e *Error
		if (errors.As(err, &e) && e.Permanent) || attempts >= MaxAttempts {
			if err := s.giveUp(ctx, d.id, d.addr, attempts, text); err != nil {
				return err
			}
			r.Failed++
			s.logf("notify: mail %d to %s given up after %d attempt(s): %s", d.id, d.addr, attempts, text)
			return nil
		}
		next := s.now().Add(Backoff[min(attempts, len(Backoff))-1])
		if _, err := s.DB.ExecContext(ctx, `UPDATE notify_outbox SET attempts = ?, next_attempt_at = ?, last_error = ? WHERE mail_id = ?`,
			attempts, next, text, d.id); err != nil {
			return err
		}
		r.Retried++
		s.logf("notify: mail %d to %s failed (attempt %d of %d, next %s): %s", d.id, d.addr, attempts, MaxAttempts, next.Format(time.RFC3339), text)
		return nil
	}
	for i, d := range ds {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		msg, err := Message{From: s.Cfg.From, To: d.addr, Subject: d.subject, Body: d.body}.Bytes(s.now())
		if err == nil {
			err = s.Transport.Send(ctx, d.addr, msg)
		} else {
			err = &Error{Code: CodeInvalidAddress, Text: "not a valid e-mail address", Permanent: true}
		}
		if err == nil {
			if _, err := s.DB.ExecContext(ctx, `UPDATE notify_outbox SET state = 'sent', attempts = ?, sent_at = ?, next_attempt_at = NULL, last_error = NULL
				WHERE mail_id = ?`, d.attempts+1, s.now(), d.id); err != nil {
				return err
			}
			r.Sent++
			if err := s.resolveFailed(ctx, d.addr); err != nil {
				return err
			}
			continue
		}
		if err := fail(d, err); err != nil {
			return err
		}
		if transportWide(err) {
			// The server or the config failed, not this mail: every other due mail of the pass counts the same
			// attempt without trying, so a dead server costs one timeout per pass and the mails age together.
			for _, o := range ds[i+1:] {
				if err := fail(o, err); err != nil {
					return err
				}
			}
			break
		}
	}
	return nil
}

// giveUp marks a mail failed and raises notify_failed unless one is still open or acknowledged.
func (s *Service) giveUp(ctx context.Context, id int64, addr string, attempts int, text string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE notify_outbox SET state = 'failed', attempts = ?, next_attempt_at = NULL, last_error = ? WHERE mail_id = ?`,
		attempts, text, id); err != nil {
		return err
	}
	var open int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM alerts WHERE kind = ? AND state <> 'resolved'", AlertNotifyFailed).Scan(&open); err != nil {
		return err
	}
	if open == 0 {
		msg := fmt.Sprintf("E-mail to %s given up after %d attempt(s): %s", addr, attempts, text)
		if _, err := alerts.Raise(ctx, tx, AlertNotifyFailed, "error", "", "notify:mail:"+strconv.FormatInt(id, 10),
			map[string]any{"text": msg, "mail_id": id, "address": addr, "error": text}); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// resolveFailed resolves the notify_failed alert when a mail to its address went through.
func (s *Service) resolveFailed(ctx context.Context, addr string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE alerts SET state = 'resolved' WHERE kind = ? AND state <> 'resolved'
		AND JSON_UNQUOTE(JSON_EXTRACT(data, '$.address')) = ?`, AlertNotifyFailed, addr)
	return err
}
