// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package db_test

import (
	"os"
	"strings"
	"testing"

	"mmp/server/internal/testdb"
)

// Migration 0029 resolves the rule of every existing schedule once, as settings.Members does (active devices with a
// device record), so a schedule plans for the same devices right after the upgrade as right before it. The test runs
// the migration's UPDATE on rows made as 0012 made them (matched_devices at its default).
func TestMigration0029ResolvesRules(t *testing.T) {
	d, _ := testdb.New(t)
	b, err := os.ReadFile("migrations/0029_schedule_snapshot.sql")
	if err != nil {
		t.Fatal(err)
	}
	stmt := string(b)[strings.Index(string(b), "UPDATE schedules"):]
	dev := func(id, state string, version int, classes string) {
		if _, err := d.Exec(`INSERT INTO devices (device_id, state, classes, record_version, executor_key_id, executor_alg, executor_pub, os_family)
			VALUES (?, ?, ?, ?, ?, 'ed25519', 'x', 'ubuntu')`, id, state, classes, version, "key-"+id); err != nil {
			t.Fatal(err)
		}
	}
	dev("d1", "active", 1, `["lab","web"]`)
	dev("d2", "active", 1, `["lab"]`)
	dev("d3", "active", 1, `null`)
	dev("d4", "revoked", 1, `["web"]`) // not active
	dev("d5", "active", 0, `["web"]`)  // no device record yet
	for _, tg := range [][2]string{{"d1", "canary"}, {"d2", "canary"}, {"d3", "a_b"}, {"d4", "canary"}, {"d5", "canary"}} {
		d.Exec("INSERT INTO device_tags (device_id, tag) VALUES (?, ?)", tg[0], tg[1])
	}
	sched := func(name, rule string) {
		if _, err := d.Exec(`INSERT INTO schedules (schedule_id, name, task_digest, params, rule, rrule, tz, validity_s, created_by, created_at)
			VALUES (UUID(), ?, 'sha256:x', '{}', ?, 'FREQ=DAILY', 'UTC', 3600, 'admin:test', NOW(6))`, name, rule); err != nil {
			t.Fatal(err)
		}
	}
	sched("all", `{"all":true}`)
	sched("tag", `{"tags":["canary"]}`)
	sched("tag-underscore", `{"tags":["axb","a_b"]}`) // _ is no wildcard
	sched("class", `{"classes":["web"]}`)
	sched("mixed", `{"device_ids":["d3"],"tags":["canary"],"classes":["lab"]}`)
	sched("listed", `{"device_ids":["d1","d2"]}`)
	sched("nothing", `{"tags":["no-such-tag"]}`)
	if _, err := d.Exec(stmt); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"all":            `["d1","d2","d3"]`,
		"tag":            `["d1","d2"]`,
		"tag-underscore": `["d3"]`,
		"class":          `["d1"]`,
		"mixed":          `["d1","d2"]`, // d3 is a listed device: in the rule, not in the snapshot
		"listed":         `[]`,
		"nothing":        `[]`,
	}
	for name, w := range want {
		var got string
		var by *string
		var at *string
		if err := d.QueryRow("SELECT matched_devices, matched_by, matched_at FROM schedules WHERE name = ?", name).Scan(&got, &by, &at); err != nil {
			t.Fatal(err)
		}
		got = strings.ReplaceAll(got, " ", "")
		if got != w {
			t.Errorf("%s: %s, want %s", name, got, w)
		}
		ruleBased := name != "listed"
		if ruleBased && (by == nil || *by != "migration" || at == nil) || !ruleBased && (by != nil || at != nil) {
			t.Errorf("%s: matched_by %v matched_at %v", name, by, at)
		}
	}
}
