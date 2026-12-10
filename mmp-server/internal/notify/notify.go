// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package notify sends alerts by e-mail (docs/notifications.md). The SMTP server and its authentication are in the
// server config (notify.smtp), the secrets in systemd credentials; who gets which alerts is in notify_recipients,
// set in the GUI or with mmp-admin notify. The worker's Tick enqueues every new alert once (one digest mail per
// recipient and pass) into notify_outbox and sends what is due, with retries.
//
// The functions for the GUI: ListRecipients, AddRecipient, UpdateRecipient, SetRecipientEnabled, ListOutbox,
// (*Service).SendTest and (*Service).Status.
package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"mmp/server/internal/audit"
	"mmp/server/internal/config"
	"mmp/server/internal/db"
)

// Severities in rising order. Alerts of an unknown severity count as error.
var Severities = []string{"warning", "error", "high", "critical"}

// SeverityRank is the position of a severity in Severities (unknown: that of error).
func SeverityRank(s string) int {
	if i := slices.Index(Severities, s); i >= 0 {
		return i
	}
	return 1
}

// Service is notifications for one process (serve: the GUI's functions; worker: Tick).
type Service struct {
	DB        *sql.DB
	Cfg       *config.SMTP // nil: not configured (nothing is sent; alerts raised meanwhile are never mailed)
	GUIURL    string       // base of the links in mails; "" = no links
	Transport *Transport
	Log       *log.Logger
	Now       func() time.Time
}

// New returns the service for the config. The credentials are read at the first mail.
func New(cfg *config.Config, d *sql.DB, logger *log.Logger) *Service {
	return &Service{DB: d, Cfg: cfg.Notify.SMTP, GUIURL: cfg.Notify.GUIURL, Transport: NewTransport(cfg.Notify.SMTP), Log: logger, Now: time.Now}
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) logf(f string, a ...any) {
	if s.Log != nil {
		s.Log.Printf(f, a...)
	}
}

// Status is what the GUI shows about the transport: no secrets, no credential contents.
type Status struct {
	Configured bool   `json:"configured"`
	Host       string `json:"host,omitempty"`
	Port       int    `json:"port,omitempty"`
	TLS        string `json:"tls,omitempty"`  // starttls, implicit, none
	Auth       string `json:"auth,omitempty"` // none, password, oauth2, certificate
	From       string `json:"from,omitempty"`
	Username   string `json:"username,omitempty"` // password and oauth2: the login / mailbox
	GUIURL     string `json:"gui_url,omitempty"`
}

// Status describes the configured transport.
func (s *Service) Status() Status {
	if s == nil || s.Cfg == nil {
		return Status{}
	}
	c := s.Cfg
	return Status{Configured: true, Host: c.Host, Port: c.Port, TLS: c.TLS, Auth: c.Auth, From: c.From, Username: c.Username, GUIURL: s.GUIURL}
}

// ---- recipients

// Recipient is one row of notify_recipients.
type Recipient struct {
	ID          int64     `json:"id"`
	Address     string    `json:"address"`
	Enabled     bool      `json:"enabled"`
	MinSeverity string    `json:"min_severity"`
	Kinds       []string  `json:"kinds"` // empty: every kind
	Note        string    `json:"note"`
	Summary     bool      `json:"summary"` // also gets the patch summary (no alert filter applies to it)
	CreatedBy   string    `json:"created_by"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedBy   string    `json:"updated_by"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// RecipientInput is what AddRecipient and UpdateRecipient take (UpdateRecipient ignores Address: an address is
// changed by adding the new one and disabling the old).
type RecipientInput struct {
	Address     string
	MinSeverity string   // default warning
	Kinds       []string // empty: every kind
	Note        string
	Summary     bool // gets the patch summary
}

// Errors of the recipient functions (texts are safe to show).
var (
	ErrSeverity  = errors.New("notify: min_severity must be warning, error, high or critical")
	ErrKind      = errors.New("notify: an alert kind is 1-64 of a-z, 0-9 and _")
	ErrNote      = errors.New("notify: the note is at most 255 bytes, one line")
	ErrDuplicate = errors.New("notify: that address is already a recipient")
	ErrNoRecip   = errors.New("notify: no such recipient")
)

func (in *RecipientInput) check() error {
	if in.MinSeverity == "" {
		in.MinSeverity = "warning"
	}
	if !slices.Contains(Severities, in.MinSeverity) {
		return ErrSeverity
	}
	seen := map[string]bool{}
	var ks []string
	for _, k := range in.Kinds {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		if len(k) > 64 || strings.IndexFunc(k, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_') }) >= 0 {
			return ErrKind
		}
		if !seen[k] {
			seen[k] = true
			ks = append(ks, k)
		}
	}
	slices.Sort(ks)
	in.Kinds = ks
	in.Note = strings.TrimSpace(in.Note)
	if len(in.Note) > 255 || strings.ContainsAny(in.Note, "\r\n\x00") {
		return ErrNote
	}
	return nil
}

func kindsJSON(k []string) string {
	if k == nil {
		k = []string{}
	}
	b, _ := json.Marshal(k)
	return string(b)
}

// Times are read as Unix seconds: the pool has no parseTime.
const recipientCols = `recipient_id, address, enabled, min_severity, kinds, note, summary, created_by, FLOOR(UNIX_TIMESTAMP(created_at)), updated_by,
	FLOOR(UNIX_TIMESTAMP(updated_at))`

func scanRecipient(sc interface{ Scan(...any) error }) (Recipient, error) {
	var r Recipient
	var kinds string
	var created, updated int64
	if err := sc.Scan(&r.ID, &r.Address, &r.Enabled, &r.MinSeverity, &kinds, &r.Note, &r.Summary, &r.CreatedBy, &created, &r.UpdatedBy, &updated); err != nil {
		return r, err
	}
	r.CreatedAt, r.UpdatedAt = time.Unix(created, 0).UTC(), time.Unix(updated, 0).UTC()
	json.Unmarshal([]byte(kinds), &r.Kinds)
	if r.Kinds == nil {
		r.Kinds = []string{}
	}
	return r, nil
}

// ListRecipients returns every recipient, enabled first, then by address.
func ListRecipients(ctx context.Context, q db.Querier) ([]Recipient, error) {
	rows, err := q.QueryContext(ctx, "SELECT "+recipientCols+" FROM notify_recipients ORDER BY enabled DESC, address")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Recipient
	for rows.Next() {
		r, err := scanRecipient(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetRecipient returns one recipient by ID.
func GetRecipient(ctx context.Context, q db.Querier, id int64) (Recipient, error) {
	r, err := scanRecipient(q.QueryRowContext(ctx, "SELECT "+recipientCols+" FROM notify_recipients WHERE recipient_id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNoRecip
	}
	return r, err
}

// FindRecipient returns one recipient by address.
func FindRecipient(ctx context.Context, q db.Querier, address string) (Recipient, error) {
	r, err := scanRecipient(q.QueryRowContext(ctx, "SELECT "+recipientCols+" FROM notify_recipients WHERE address = ?", strings.TrimSpace(address)))
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNoRecip
	}
	return r, err
}

func auditView(r Recipient) map[string]any {
	return map[string]any{"address": r.Address, "enabled": r.Enabled, "min_severity": r.MinSeverity, "kinds": r.Kinds, "note": r.Note, "summary": r.Summary}
}

// AddRecipient adds an enabled recipient and appends a notify.recipient.add audit row in the same transaction.
// actor is the audit actor (e.g. "user:<name>").
func AddRecipient(ctx context.Context, d *sql.DB, actor string, in RecipientInput) (int64, error) {
	addr, err := ValidAddress(in.Address)
	if err != nil {
		return 0, err
	}
	in.Address = addr
	if err := in.check(); err != nil {
		return 0, err
	}
	var id int64
	err = db.Tx(ctx, d, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM notify_recipients WHERE address = ?", addr).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return ErrDuplicate
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO notify_recipients (address, enabled, min_severity, kinds, note, summary, created_by, created_at, updated_by, updated_at)
			VALUES (?, 1, ?, ?, ?, ?, ?, NOW(6), ?, NOW(6))`, addr, in.MinSeverity, kindsJSON(in.Kinds), in.Note, in.Summary, actor, actor)
		if err != nil {
			return err
		}
		id, _ = res.LastInsertId()
		r := Recipient{Address: addr, Enabled: true, MinSeverity: in.MinSeverity, Kinds: in.Kinds, Note: in.Note, Summary: in.Summary}
		if r.Kinds == nil {
			r.Kinds = []string{}
		}
		return audit.Append(ctx, tx, actor, "notify.recipient.add", fmt.Sprintf("notify_recipient:%d", id), map[string]any{"value": auditView(r)})
	})
	return id, err
}

// UpdateRecipient changes a recipient's filter, note and patch-summary tick (not its address) and appends a notify.recipient.update
// audit row with the old and new values, in one transaction. Nothing changed: no row, no audit.
func UpdateRecipient(ctx context.Context, d *sql.DB, actor string, id int64, in RecipientInput) error {
	if err := in.check(); err != nil {
		return err
	}
	return db.Tx(ctx, d, func(tx *sql.Tx) error {
		old, err := scanRecipient(tx.QueryRowContext(ctx, "SELECT "+recipientCols+" FROM notify_recipients WHERE recipient_id = ? FOR UPDATE", id))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNoRecip
		}
		if err != nil {
			return err
		}
		nw := old
		nw.MinSeverity, nw.Kinds, nw.Note, nw.Summary = in.MinSeverity, in.Kinds, in.Note, in.Summary
		if nw.Kinds == nil {
			nw.Kinds = []string{}
		}
		if old.MinSeverity == nw.MinSeverity && slices.Equal(old.Kinds, nw.Kinds) && old.Note == nw.Note && old.Summary == nw.Summary {
			return nil
		}
		if _, err := tx.ExecContext(ctx, `UPDATE notify_recipients SET min_severity = ?, kinds = ?, note = ?, summary = ?, updated_by = ?, updated_at = NOW(6)
			WHERE recipient_id = ?`, nw.MinSeverity, kindsJSON(nw.Kinds), nw.Note, nw.Summary, actor, id); err != nil {
			return err
		}
		return audit.Append(ctx, tx, actor, "notify.recipient.update", fmt.Sprintf("notify_recipient:%d", id),
			map[string]any{"old": auditView(old), "value": auditView(nw)})
	})
}

// SetRecipientEnabled enables or disables a recipient (there is no delete) and appends a notify.recipient.update
// audit row with the old and new values. Queued mails to a disabled recipient are still sent.
func SetRecipientEnabled(ctx context.Context, d *sql.DB, actor string, id int64, enabled bool) error {
	return db.Tx(ctx, d, func(tx *sql.Tx) error {
		old, err := scanRecipient(tx.QueryRowContext(ctx, "SELECT "+recipientCols+" FROM notify_recipients WHERE recipient_id = ? FOR UPDATE", id))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNoRecip
		}
		if err != nil {
			return err
		}
		if old.Enabled == enabled {
			return nil
		}
		if _, err := tx.ExecContext(ctx, `UPDATE notify_recipients SET enabled = ?, updated_by = ?, updated_at = NOW(6) WHERE recipient_id = ?`,
			enabled, actor, id); err != nil {
			return err
		}
		nw := old
		nw.Enabled = enabled
		return audit.Append(ctx, tx, actor, "notify.recipient.update", fmt.Sprintf("notify_recipient:%d", id),
			map[string]any{"old": auditView(old), "value": auditView(nw)})
	})
}

// ---- outbox

// Mail is one row of notify_outbox.
type Mail struct {
	ID            int64      `json:"id"`
	RecipientID   *int64     `json:"recipient_id,omitempty"`
	Address       string     `json:"address"`
	Kind          string     `json:"kind"` // alerts, summary, test
	Subject       string     `json:"subject"`
	Body          string     `json:"body"`
	AlertIDs      []int64    `json:"alert_ids"`
	Severity      string     `json:"severity"` // the highest of the alerts
	State         string     `json:"state"`    // queued, sent, failed
	Attempts      int        `json:"attempts"`
	NextAttemptAt *time.Time `json:"next_attempt_at,omitempty"`
	LastError     string     `json:"last_error,omitempty"` // "code: text", no secrets
	CreatedAt     time.Time  `json:"created_at"`
	SentAt        *time.Time `json:"sent_at,omitempty"`
}

// Mail states.
const (
	StateQueued = "queued"
	StateSent   = "sent"
	StateFailed = "failed"
)

// ListOutbox returns the newest mails first, at most limit (1..1000, default 100); state "" is every state.
func ListOutbox(ctx context.Context, q db.Querier, state string, limit int) ([]Mail, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	where, args := "", []any{}
	if state != "" {
		where, args = "WHERE state = ?", append(args, state)
	}
	rows, err := q.QueryContext(ctx, `SELECT mail_id, recipient_id, address, kind, subject, body, alert_ids, severity, state, attempts,
		FLOOR(UNIX_TIMESTAMP(next_attempt_at)), COALESCE(last_error, ''), FLOOR(UNIX_TIMESTAMP(created_at)), FLOOR(UNIX_TIMESTAMP(sent_at)) FROM notify_outbox `+where+` ORDER BY mail_id DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Mail
	for rows.Next() {
		var m Mail
		var rid sql.NullInt64
		var ids string
		var next, sent sql.NullInt64
		var created int64
		if err := rows.Scan(&m.ID, &rid, &m.Address, &m.Kind, &m.Subject, &m.Body, &ids, &m.Severity, &m.State, &m.Attempts, &next, &m.LastError,
			&created, &sent); err != nil {
			return nil, err
		}
		m.CreatedAt = time.Unix(created, 0).UTC()
		if rid.Valid {
			m.RecipientID = &rid.Int64
		}
		json.Unmarshal([]byte(ids), &m.AlertIDs)
		if next.Valid {
			t := time.Unix(next.Int64, 0).UTC()
			m.NextAttemptAt = &t
		}
		if sent.Valid {
			t := time.Unix(sent.Int64, 0).UTC()
			m.SentAt = &t
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ---- test mail

// SendTest sends a test mail to to at once, through the same transport as the alerts, records it in the outbox
// (kind test, sent or failed) and appends a notify.test audit row. The error is safe to show: an *Error (code and
// text without secrets), ErrAddress, or a database error.
func (s *Service) SendTest(ctx context.Context, actor, to string) error {
	addr, err := ValidAddress(to)
	if err != nil {
		return err
	}
	if s.Cfg == nil {
		return &Error{Code: CodeNotConfigured, Text: "notify.smtp is not configured in the server config", Permanent: true}
	}
	now := s.now()
	subject := "[MMP] Test mail"
	body := "This is a test mail from ManageMyPrem.\n\n" +
		"Sent at " + now.Format("2006-01-02 15:04:05 UTC") + " by " + actor + " through " + s.Cfg.Host + " (tls " + s.Cfg.TLS + ", auth " + s.Cfg.Auth + ").\n" +
		"Alerts go to the recipients set in the GUI.\n"
	if s.GUIURL != "" {
		body += "\n" + s.GUIURL + "/alerts\n"
	}
	msg, err := Message{From: s.Cfg.From, To: addr, Subject: subject, Body: body}.Bytes(now)
	if err != nil {
		return err
	}
	sendErr := s.Transport.Send(ctx, addr, msg)
	state, lastErr, code := StateSent, sql.NullString{}, ""
	if sendErr != nil {
		state = StateFailed
		lastErr = sql.NullString{String: errText(sendErr), Valid: true}
		code = errCode(sendErr)
	}
	err = db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
		sentAt := sql.NullTime{Time: s.now(), Valid: sendErr == nil}
		res, err := tx.ExecContext(ctx, `INSERT INTO notify_outbox (recipient_id, address, kind, subject, body, alert_ids, severity, state, attempts,
			next_attempt_at, last_error, created_at, sent_at) VALUES (NULL, ?, 'test', ?, ?, '[]', '', ?, 1, NULL, ?, ?, ?)`,
			addr, subject, body, state, lastErr, now, sentAt)
		if err != nil {
			return err
		}
		id, _ := res.LastInsertId()
		data := map[string]any{"to": addr, "ok": sendErr == nil}
		if code != "" {
			data["error"] = code
		}
		return audit.Append(ctx, tx, actor, "notify.test", fmt.Sprintf("notify_mail:%d", id), data)
	})
	if sendErr != nil {
		s.logf("notify: test mail to %s failed: %s", addr, errText(sendErr))
		return sendErr
	}
	return err
}

// errText is "code: text" of a send error, at most 255 bytes, no secrets (Transport.safe has scrubbed it).
func errText(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return oneLine(e.Code+": "+e.Text, 250)
	}
	return oneLine(CodeProtocol+": "+err.Error(), 250)
}

func errCode(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return CodeProtocol
}

// ---- retention

// Ages after which PruneOutbox removes mails: sent ones after 30 days, failed ones after 90; queued ones never.
const (
	KeepSent   = 30 * 24 * time.Hour
	KeepFailed = 90 * 24 * time.Hour
)

// PruneOutbox removes sent and failed mails older than KeepSent / KeepFailed, at most limit rows per state, with the
// retention account. It returns how many rows went.
func PruneOutbox(ctx context.Context, d *sql.DB, now time.Time, limit int) (int, error) {
	n := 0
	for _, x := range []struct {
		state string
		keep  time.Duration
	}{{StateSent, KeepSent}, {StateFailed, KeepFailed}} {
		res, err := d.ExecContext(ctx, "DELETE FROM notify_outbox WHERE state = ? AND created_at < ? LIMIT ?", x.state, now.UTC().Add(-x.keep), limit)
		if err != nil {
			return n, err
		}
		c, _ := res.RowsAffected()
		n += int(c)
	}
	return n, nil
}
