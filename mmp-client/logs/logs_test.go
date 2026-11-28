// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package logs

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"mmp/common/payload"
	"mmp/common/schema"
)

func filtersOf(t *testing.T, s string) *payload.LogFilters {
	t.Helper()
	var f payload.LogFilters
	if err := json.Unmarshal([]byte(s), &f); err != nil {
		t.Fatal(err)
	}
	return &f
}

// LLD Client 9.1, 10.3: exclude, redaction on the device (messages and fields), level mapping (R199), the entry size
// cap and the daily cap after redaction with on_cap errors_only and stop.
func TestProcess(t *testing.T) {
	f := filtersOf(t, `{"exclude":[{"message_regex":"^pam_unix\\(cron:session\\)"}],
		"redact":[{"pattern":"(?i)(password|token|secret)=\\S+","replace":"$1=***"}],
		"max_entry_bytes":100,"daily_cap_bytes":220,"on_cap":"errors_only"}`)
	p, err := New(f)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 23, 12, 0, 0, 0, time.Local)
	raw := func(prio int64, msg string, fields map[string]string) Raw {
		return Raw{TS: now.Unix(), Source: "journald", Native: "journald", Level: prio, Message: msg, Fields: fields}
	}
	var u Usage
	out := p.Process([]Raw{
		raw(3, "pam_unix(cron:session): session opened", nil),
		raw(3, "login failed password=hunter2 user=x", map[string]string{"cmdline": "app --token=abc TOKEN=def"}),
		raw(7, "debug\x00line\twith tab", nil),
		raw(9, "unknown priority", nil),
		raw(4, strings.Repeat("é", 100), nil),
	}, &u, now, schema.LogLevel)
	if len(out) != 3 {
		t.Fatalf("%d entries: %+v", len(out), out)
	}
	if out[0].Message != "login failed password=*** user=x" || out[0].Level != "error" || out[0].Fields["cmdline"] != "app --token=*** TOKEN=***" {
		t.Fatalf("redacted: %+v", out[0])
	}
	if out[1].Message != "debugline\twith tab" || out[1].Level != "debug" {
		t.Fatalf("cleaned: %+v", out[1])
	}
	if len(out[2].Message) > 100 || len(out[2].Message) < 98 || !strings.HasPrefix(out[2].Message, "é") || !strings.HasSuffix(out[2].Message, "é") || out[2].Level != "warning" {
		t.Fatalf("cut to max_entry_bytes on a rune boundary: %d bytes", len(out[2].Message))
	}
	// About 180 of the day's 220 bytes are used: errors_only keeps errors and drops the rest, counting them.
	out = p.Process([]Raw{raw(6, strings.Repeat("x", 50), nil), raw(6, "info", nil), raw(2, "critical", nil)}, &u, now, schema.LogLevel)
	if len(out) != 1 || out[0].Level != "critical" || !u.CapHit || u.DroppedAt != 2 {
		t.Fatalf("errors_only: %+v %+v", out, u)
	}
	// A new day starts again.
	out = p.Process([]Raw{raw(6, "next day", nil)}, &u, now.Add(24*time.Hour), schema.LogLevel)
	if len(out) != 1 || u.CapHit {
		t.Fatalf("next day: %+v %+v", out, u)
	}
	f.OnCap = "stop"
	u = Usage{}
	var five []Raw
	for range 5 {
		five = append(five, raw(3, strings.Repeat("y", 55), nil))
	}
	out = p.Process(five, &u, now, schema.LogLevel)
	if len(out) != 4 || u.DroppedAt != 1 {
		t.Fatalf("stop: %d kept, %+v", len(out), u)
	}
}

func TestMatching(t *testing.T) {
	for _, c := range []struct {
		pat, unit string
		want      bool
	}{{"sshd.service", "sshd.service", true}, {"mmp-*.service", "mmp-agent.service", true}, {"mmp-*.service", "mmp-.service", true},
		{"mmp-*.service", "mmp.service", false}, {"apt-daily*.service", "apt-daily-upgrade.service", true}, {"*.timer", "x.service", false}} {
		if UnitMatch(c.pat, c.unit) != c.want {
			t.Errorf("%s %s", c.pat, c.unit)
		}
	}
	rules := []payload.JournaldRule{{PriorityMax: 4}, {Units: []string{"sshd.service"}, PriorityMax: 6}}
	if !JournaldMatch(rules, 4, "") || JournaldMatch(rules, 6, "cron.service") || !JournaldMatch(rules, 6, "sshd.service") || JournaldMatch(rules, 7, "sshd.service") {
		t.Fatal("journald rules")
	}
	two, five := int64(2), int64(4)
	x := EventXPath([]payload.EventlogRule{{Channel: "System", LevelMax: &two}, {Channel: "System", LevelMax: &five, EventIDs: []int64{4625, 4740}}}, 42)
	if x != "*[System[EventRecordID > 42 and (((Level >= 1 and Level <= 2)) or ((Level <= 4) and (EventID=4625 or EventID=4740)))]]" {
		t.Fatal(x)
	}
	var es []payload.LogEntry
	for range 5 {
		es = append(es, payload.LogEntry{Message: strings.Repeat("m", 100)})
	}
	if b := Batches(es, 2, 1<<20); len(b) != 3 || len(b[2]) != 1 {
		t.Fatalf("by count: %d", len(b))
	}
	if b := Batches(es, 100, 400); len(b) != 3 {
		t.Fatalf("by bytes: %d", len(b))
	}
}
