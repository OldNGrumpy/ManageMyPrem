// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package logquery reads the stored LOGBATCH entries (LLD Server 4.4, 12) for mmp-admin logs query and the GUI's log
// page: a time range, a device (ID or reported host name), a minimum level, a source prefix and a text, newest first.
package logquery

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Levels in order (LOGBATCH, Common 5.13).
var Levels = []string{"debug", "info", "warning", "error", "critical"}

// ParseWhen reads a time: a duration back from now ("2h", "30m"), RFC 3339, "2006-01-02 15:04" (UTC) or Unix seconds.
func ParseWhen(s string, now time.Time) (int64, error) {
	if d, err := time.ParseDuration(s); err == nil {
		return now.Add(-d).Unix(), nil
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return n, nil
	}
	for _, l := range []string{time.RFC3339, "2006-01-02 15:04", "2006-01-02T15:04", "2006-01-02"} {
		if t, err := time.Parse(l, s); err == nil {
			return t.Unix(), nil
		}
	}
	return 0, fmt.Errorf("time %q: a duration back from now (2h), RFC 3339, \"YYYY-MM-DD HH:MM\" (UTC) or Unix seconds", s)
}

// Filter selects entries; empty fields don't filter. From/To are Unix seconds.
type Filter struct {
	From, To int64
	Device   string // device ID, or a reported host name
	Level    string // minimum level
	Source   string // prefix, e.g. journald or eventlog:System
	Text     string // the message contains it, case-insensitive
	Limit    int
}

// Entry is one stored log entry.
type Entry struct {
	TS       int64  `json:"ts"`
	DeviceID string `json:"device_id"`
	Host     string `json:"host"`
	Level    string `json:"level"`
	Source   string `json:"source"`
	Message  string `json:"message"`
	Fields   string `json:"fields"` // JSON object
	BatchSeq int64  `json:"batch_seq"`
}

// ResolveDevice turns a host name into the device ID of the most recently seen device with it.
func ResolveDevice(ctx context.Context, d *sql.DB, dev string) (string, error) {
	if dev == "" || len(dev) == 36 {
		return dev, nil
	}
	var id string
	if err := d.QueryRowContext(ctx, "SELECT device_id FROM devices WHERE hostname_reported = ? ORDER BY last_seen_at DESC LIMIT 1", dev).Scan(&id); err != nil {
		return "", fmt.Errorf("no device with host name %s", dev)
	}
	return id, nil
}

// Query returns the matching entries, newest first (at most Limit, default 100, max 5,000).
func Query(ctx context.Context, d *sql.DB, f Filter) ([]Entry, error) {
	dev, err := ResolveDevice(ctx, d, f.Device)
	if err != nil {
		return nil, err
	}
	if f.Limit <= 0 {
		f.Limit = 100
	}
	f.Limit = min(f.Limit, 5000)
	q := `SELECT e.ts, e.device_id, COALESCE(d.hostname_reported, ''), e.level, e.source, e.message, e.fields, e.batch_seq
		FROM log_entries e LEFT JOIN devices d ON d.device_id = e.device_id WHERE e.ts >= ? AND e.ts <= ?`
	qa := []any{f.From, f.To}
	if dev != "" {
		q += " AND e.device_id = ?"
		qa = append(qa, dev)
	}
	if f.Level != "" {
		i := -1
		for j, l := range Levels {
			if l == f.Level {
				i = j
			}
		}
		if i < 0 {
			return nil, errors.New("level: debug, info, warning, error or critical")
		}
		q += " AND e.level IN ('" + strings.Join(Levels[i:], "','") + "')"
	}
	if f.Source != "" {
		q += " AND e.source LIKE CONCAT(?, '%')"
		qa = append(qa, f.Source)
	}
	if f.Text != "" {
		q += " AND LOWER(e.message) LIKE CONCAT('%', LOWER(?), '%')"
		qa = append(qa, f.Text)
	}
	q += " ORDER BY e.ts DESC, e.entry_id DESC LIMIT ?"
	qa = append(qa, f.Limit)
	rows, err := d.QueryContext(ctx, q, qa...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Entry{}
	for rows.Next() {
		var e Entry
		if err := rows.Scan(&e.TS, &e.DeviceID, &e.Host, &e.Level, &e.Source, &e.Message, &e.Fields, &e.BatchSeq); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
