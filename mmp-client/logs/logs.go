// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package logs is the executor's log collector, logs.collect (LLD Client 8.3, 9.1, 10.1, 10.3): it reads the entries
// the held log_filters CONFIG_ITEM selects since the stored cursors (journald on Linux, the Event Log on Windows),
// drops the excluded ones, redacts on the device before anything is signed, caps each entry at max_entry_bytes and
// the day (device local midnight) at daily_cap_bytes, counted after redaction, with on_cap errors_only or stop.
// The caller signs the kept entries as LOGBATCHes and stores the new cursors in the same transaction, so an entry is
// sent once.
package logs

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"mmp/common/payload"
)

// Raw is an entry as read: native level, before filtering.
type Raw struct {
	TS      int64
	Source  string // "journald" or "eventlog:<channel>"
	Native  string // "journald" or "eventlog" (schema.LogLevel)
	Level   int64
	Message string
	Fields  map[string]string
}

// Reader reads entries after the cursors (source → cursor) and returns the new cursors. A source without a cursor
// starts at its current end: no history is sent. At most max entries are read per call.
type Reader interface {
	Read(ctx context.Context, f *payload.LogFilters, cursors map[string]string, max int) ([]Raw, map[string]string, error)
}

// ErrCursorReset: a source's cursor was gone and it restarted at its current end; the new cursors are returned with
// it and should be stored (entries in between are lost, and logged).
var ErrCursorReset = errors.New("logs: cursor reset")

// Usage is the day's count (LLD Client 5.7 daily_usage).
type Usage struct {
	Day       string // local date
	Bytes     int64
	CapHit    bool
	DroppedAt int64 // entries dropped at the cap since the previous batch
}

// Processor applies a log_filters body.
type Processor struct {
	f       *payload.LogFilters
	exclude []*regexp.Regexp
	redact  []*regexp.Regexp
}

// New compiles the filters' expressions (RE2, checked at install, N104).
func New(f *payload.LogFilters) (*Processor, error) {
	p := &Processor{f: f}
	for _, e := range f.Exclude {
		re, err := regexp.Compile(e.MessageRegex)
		if err != nil {
			return nil, fmt.Errorf("logs: exclude %q: %v", e.MessageRegex, err)
		}
		p.exclude = append(p.exclude, re)
	}
	for _, r := range f.Redact {
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return nil, fmt.Errorf("logs: redact %q: %v", r.Pattern, err)
		}
		p.redact = append(p.redact, re)
	}
	return p, nil
}

// Redact applies every redact rule to s (Go regexp template expansion, $1 etc.).
func (p *Processor) Redact(s string) string {
	for i, re := range p.redact {
		s = re.ReplaceAllString(s, p.f.Redact[i].Replace)
	}
	return s
}

// truncate cuts s to at most n bytes on a rune boundary.
func truncate(s string, n int64) string {
	if int64(len(s)) <= n {
		return s
	}
	cut := int(n)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// clean keeps a string valid UTF-8 without control characters other than tab and newline.
func clean(s string) string {
	s = strings.ToValidUTF8(s, "�")
	return strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r >= 0x20 && r != 0x7f {
			return r
		}
		return -1
	}, s)
}

// Process turns raw entries into LOGBATCH entries: exclude, redact (message and field values), level mapping,
// max_entry_bytes (the message is cut so message and fields fit), and the daily cap (after redaction). level maps a
// native level (schema.LogLevel); entries it refuses are dropped. now is the local time for the day boundary.
func (p *Processor) Process(raws []Raw, u *Usage, now time.Time, level func(source string, n int64) (string, bool)) []payload.LogEntry {
	day := now.Format("2006-01-02")
	if u.Day != day {
		u.Day, u.Bytes, u.CapHit = day, 0, false
	}
	var out []payload.LogEntry
	for _, r := range raws {
		msg := clean(r.Message)
		skip := false
		for _, re := range p.exclude {
			if re.MatchString(msg) {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		lv, ok := level(r.Native, r.Level)
		if !ok {
			continue
		}
		msg = p.Redact(msg)
		fields := map[string]string{}
		size := int64(0)
		for k, v := range r.Fields {
			if len(fields) == 32 {
				break
			}
			v = truncate(p.Redact(clean(v)), 1024)
			fields[k] = v
			size += int64(len(k) + len(v))
		}
		if lim := p.f.MaxEntryBytes; lim > 0 && size+int64(len(msg)) > lim {
			msg = truncate(msg, max(0, lim-size))
		}
		size += int64(len(msg))
		if u.CapHit || p.f.DailyCapBytes > 0 && u.Bytes+size > p.f.DailyCapBytes {
			u.CapHit = true
			if p.f.OnCap == "stop" || lv != "error" && lv != "critical" {
				u.DroppedAt++
				continue
			}
		}
		u.Bytes += size
		out = append(out, payload.LogEntry{TS: r.TS, Source: r.Source, Level: lv, Message: msg, Fields: fields})
	}
	return out
}

// UnitMatch matches a systemd unit against a units entry: exact, or one * anywhere (LLD Client 9.1).
func UnitMatch(pattern, unit string) bool {
	pre, suf, star := strings.Cut(pattern, "*")
	if !star {
		return pattern == unit
	}
	return len(unit) >= len(pre)+len(suf) && strings.HasPrefix(unit, pre) && strings.HasSuffix(unit, suf)
}

// JournaldMatch reports whether a journald entry (priority, unit) is selected by any rule.
func JournaldMatch(rules []payload.JournaldRule, prio int64, unit string) bool {
	for _, r := range rules {
		if prio > r.PriorityMax {
			continue
		}
		if len(r.Units) == 0 {
			return true
		}
		for _, u := range r.Units {
			if UnitMatch(u, unit) {
				return true
			}
		}
	}
	return false
}

// EventXPath is the XPath of a channel's rules after a record ID (Windows): the rules OR'ed; a rule's level_max
// (1..L, and 0 when L >= 4: LogAlways counts as 4) AND its event IDs.
func EventXPath(rules []payload.EventlogRule, after int64) string {
	var ors []string
	for _, r := range rules {
		var ands []string
		if r.LevelMax != nil {
			l := *r.LevelMax
			c := fmt.Sprintf("(Level >= 1 and Level <= %d)", l)
			if l >= 4 {
				c = fmt.Sprintf("(Level <= %d)", l)
			}
			ands = append(ands, c)
		}
		if len(r.EventIDs) > 0 {
			var ids []string
			for _, id := range r.EventIDs {
				ids = append(ids, fmt.Sprintf("EventID=%d", id))
			}
			ands = append(ands, "("+strings.Join(ids, " or ")+")")
		}
		if len(ands) > 0 {
			ors = append(ors, "("+strings.Join(ands, " and ")+")")
		}
	}
	sel := fmt.Sprintf("EventRecordID > %d", after)
	if len(ors) > 0 {
		sel += " and (" + strings.Join(ors, " or ") + ")"
	}
	return "*[System[" + sel + "]]"
}

// Batches splits entries into LOGBATCH-sized groups: each at most maxEntries entries and roughly maxBytes of
// entries (the envelope limit is 4 MiB, Common 13).
func Batches(entries []payload.LogEntry, maxEntries int, maxBytes int) [][]payload.LogEntry {
	var out [][]payload.LogEntry
	var cur []payload.LogEntry
	size := 0
	for _, e := range entries {
		n := len(e.Message) + 64
		for k, v := range e.Fields {
			n += len(k) + len(v) + 8
		}
		if len(cur) > 0 && (len(cur) >= maxEntries || size+n > maxBytes) {
			out = append(out, cur)
			cur, size = nil, 0
		}
		cur = append(cur, e)
		size += n
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}
