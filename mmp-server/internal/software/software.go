// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package software keeps the installed software of each device and its history (docs/patch-status.md "Installed
// software"): the packages (Linux) and programs (Windows) sections of the INVENTORY envelopes the server verified
// against the device's executor key, diffed in the intake transaction of each INVENTORY (Inventory, called by
// package ingest) or from inventory_latest (Backfill), and the finished jobs that change software (Result), which
// the read functions (read.go) name as "likely by" for the changes they could have made.
//
// History rules:
//   - the first list of a kind a device sends is its baseline: its rows get baseline = 1 and first_seen_at = that
//     inventory's collected_at, and no change rows are written;
//   - after that each processed list is compared with the stored one per (name, arch): one version before and one
//     after is upgraded, downgraded or changed (by Compare); otherwise each new version is installed and each version
//     no longer listed is removed (rpm keeps several kernels side by side);
//   - an inventory without the section (an older client, or a list the client couldn't read) changes nothing, nor
//     does one whose seq isn't above the processed one;
//   - a list the client cut (<list>_truncated) adds and changes but never marks anything removed.
package software

import (
	"context"
	"database/sql"
	"encoding/json"
	"sort"
	"strings"
	"unicode/utf8"
)

// Kinds of software.
const (
	KindPkg     = "pkg"     // INVENTORY sections.packages (Linux); arch is the package architecture
	KindProgram = "program" // INVENTORY sections.programs (Windows); arch is the source (hklm, hklm_wow6432)
)

// Change kinds (software_changes.change_kind).
const (
	ChangeInstalled  = "installed"
	ChangeUpgraded   = "upgraded"
	ChangeDowngraded = "downgraded"
	ChangeChanged    = "changed" // versions differ as text but compare equal
	ChangeRemoved    = "removed"
)

// sections maps each kind to its INVENTORY section.
var sections = []struct{ kind, section string }{{KindPkg, "packages"}, {KindProgram, "programs"}}

// JobKind is the kind of software a built-in action changes ("" for other actions): pkg.upgrade packages,
// wua.install programs (an update can change what Programs and Features lists).
func JobKind(action string) string {
	switch action {
	case "pkg.upgrade":
		return KindPkg
	case "wua.install":
		return KindProgram
	}
	return ""
}

// Result remembers a finished job that changes software, in the transaction that stores its RESULT (only call it
// for a newly stored RESULT). finishedAt is the RESULT's finished_at (0: not given, receivedAt is used). Other
// actions and states change nothing.
func Result(ctx context.Context, tx *sql.Tx, deviceID, jobID, action, state string, finishedAt, receivedAt int64) error {
	kind := JobKind(action)
	if kind == "" || state != "finished" {
		return nil
	}
	if finishedAt <= 0 {
		finishedAt = receivedAt
	}
	_, err := tx.ExecContext(ctx, "INSERT IGNORE INTO software_jobs (job_id, device_id, kind, action, finished_at) VALUES (?, ?, ?, ?, ?)",
		jobID, deviceID, kind, action, finishedAt)
	return err
}

// item is one listed package or program, clipped to the column sizes.
type item struct {
	name, arch, version, publisher, installDate string
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func str(o map[string]any, k string, n int) string {
	s, _ := o[k].(string)
	return clip(s, n)
}

// parseList reads one section's items (schema-checked at intake; type-checked again here, as the stored sections
// of a delta are merged JSON); entries without a name are skipped, exact duplicates dropped.
func parseList(kind string, l []any) []item {
	seen := map[item]bool{}
	var out []item
	for _, v := range l {
		o, ok := v.(map[string]any)
		if !ok {
			continue
		}
		it := item{name: str(o, "name", 256), version: str(o, "version", 128)}
		if kind == KindPkg {
			it.arch = str(o, "arch", 32)
		} else {
			it.arch, it.publisher, it.installDate = str(o, "source", 32), str(o, "publisher", 128), str(o, "install_date", 8)
		}
		if it.name == "" || seen[item{name: it.name, arch: it.arch, version: it.version}] {
			continue
		}
		seen[item{name: it.name, arch: it.arch, version: it.version}] = true
		out = append(out, it)
	}
	return out
}

// Inventory updates device_software, device_software_state and software_changes from the merged sections of an
// INVENTORY the intake just stored (in its transaction), or from inventory_latest (Backfill).
func Inventory(ctx context.Context, tx *sql.Tx, deviceID string, seq, collectedAt int64, sectionsJSON []byte) error {
	var secs map[string]any
	if err := json.Unmarshal(sectionsJSON, &secs); err != nil {
		return nil // not an object: nothing to read
	}
	for _, s := range sections {
		l, ok := secs[s.section].([]any)
		if !ok {
			continue
		}
		truncated, _ := secs[s.section+"_truncated"].(bool)
		if err := apply(ctx, tx, deviceID, s.kind, seq, collectedAt, parseList(s.kind, l), truncated); err != nil {
			return err
		}
	}
	return nil
}

type group struct{ name, arch string }

type stored struct {
	publisher, installDate string
	first                  int64
	current                bool
}

type change struct {
	g        group
	kind     string
	from, to sql.NullString
}

func ns(s string) sql.NullString { return sql.NullString{String: s, Valid: true} }

func nullIfEmpty(s string) sql.NullString { return sql.NullString{String: s, Valid: s != ""} }

// apply diffs one list against the stored rows of (device, kind).
func apply(ctx context.Context, tx *sql.Tx, dev, kind string, seq, at int64, list []item, truncated bool) error {
	if _, err := tx.ExecContext(ctx, `INSERT IGNORE INTO device_software_state (device_id, kind, inventory_seq, seen_at, baseline_at, truncated, items)
		VALUES (?, ?, 0, 0, 0, 0, 0)`, dev, kind); err != nil {
		return err
	}
	var storedSeq, prevAt int64
	if err := tx.QueryRowContext(ctx, "SELECT inventory_seq, seen_at FROM device_software_state WHERE device_id = ? AND kind = ? FOR UPDATE",
		dev, kind).Scan(&storedSeq, &prevAt); err != nil {
		return err
	}
	if seq <= storedSeq {
		return nil
	}
	baseline := storedSeq == 0

	all := map[group]map[string]*stored{}
	rows, err := tx.QueryContext(ctx, `SELECT name, arch, version, COALESCE(publisher, ''), COALESCE(install_date, ''), first_seen_at,
		removed_at IS NULL FROM device_software WHERE device_id = ? AND kind = ?`, dev, kind)
	if err != nil {
		return err
	}
	for rows.Next() {
		var g group
		var v string
		var r stored
		if err := rows.Scan(&g.name, &g.arch, &v, &r.publisher, &r.installDate, &r.first, &r.current); err != nil {
			rows.Close()
			return err
		}
		if all[g] == nil {
			all[g] = map[string]*stored{}
		}
		all[g][v] = &r
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	listed := map[group]map[string]item{}
	for _, it := range list {
		g := group{it.name, it.arch}
		if listed[g] == nil {
			listed[g] = map[string]item{}
		}
		listed[g][it.version] = it
	}
	keys := map[group]bool{}
	for g := range listed {
		keys[g] = true
	}
	for g, vs := range all {
		for _, r := range vs {
			if r.current {
				keys[g] = true
			}
		}
	}
	order := make([]group, 0, len(keys))
	for g := range keys {
		order = append(order, g)
	}
	sort.Slice(order, func(i, j int) bool {
		if order[i].name != order[j].name {
			return order[i].name < order[j].name
		}
		return order[i].arch < order[j].arch
	})

	var inserts []any // rows of 11 values
	nInserts := 0
	var changes []change
	exec := func(q string, args ...any) error { _, err := tx.ExecContext(ctx, q, args...); return err }
	add := func(g group, it item) error {
		if _, ok := all[g][it.version]; ok { // a version the device had before: installed again
			return exec(`UPDATE device_software SET removed_at = NULL, version_since = ?, publisher = ?, install_date = ? WHERE device_id = ?
				AND kind = ? AND name = ? AND arch = ? AND version = ?`, at, nullIfEmpty(it.publisher), nullIfEmpty(it.installDate), dev, kind,
				g.name, g.arch, it.version) // its first_seen_at stays
		}
		first := at
		for _, r := range all[g] {
			first = min(first, r.first)
		}
		inserts = append(inserts, dev, kind, g.name, g.arch, it.version, nullIfEmpty(it.publisher), nullIfEmpty(it.installDate), first, at,
			nil, baseline)
		nInserts++
		return nil
	}
	remove := func(g group, v string) error {
		return exec("UPDATE device_software SET removed_at = ? WHERE device_id = ? AND kind = ? AND name = ? AND arch = ? AND version = ?",
			at, dev, kind, g.name, g.arch, v)
	}
	for _, g := range order {
		old := map[string]*stored{}
		for v, r := range all[g] {
			if r.current {
				old[v] = r
			}
		}
		now := listed[g]
		if len(now) == 0 && truncated {
			continue // possibly cut from the list
		}
		var added, gone []string
		for v, it := range now {
			if r, ok := old[v]; ok {
				if r.publisher != it.publisher || r.installDate != it.installDate {
					if err := exec(`UPDATE device_software SET publisher = ?, install_date = ? WHERE device_id = ? AND kind = ? AND name = ?
						AND arch = ? AND version = ?`, nullIfEmpty(it.publisher), nullIfEmpty(it.installDate), dev, kind, g.name, g.arch, v); err != nil {
						return err
					}
				}
				continue
			}
			added = append(added, v)
		}
		for v := range old {
			if _, ok := now[v]; !ok {
				gone = append(gone, v)
			}
		}
		sort.Strings(added)
		sort.Strings(gone)
		if len(old) == 1 && len(now) == 1 && len(added) == 1 { // one version replaced by another
			from, to := gone[0], added[0]
			if err := remove(g, from); err != nil {
				return err
			}
			if err := add(g, now[to]); err != nil {
				return err
			}
			ck := ChangeChanged
			switch c := Compare(to, from); {
			case c > 0:
				ck = ChangeUpgraded
			case c < 0:
				ck = ChangeDowngraded
			}
			changes = append(changes, change{g, ck, ns(from), ns(to)})
			continue
		}
		for _, v := range added {
			if err := add(g, now[v]); err != nil {
				return err
			}
			changes = append(changes, change{g, ChangeInstalled, sql.NullString{}, ns(v)})
		}
		if truncated {
			continue
		}
		for _, v := range gone {
			if err := remove(g, v); err != nil {
				return err
			}
			changes = append(changes, change{g, ChangeRemoved, ns(v), sql.NullString{}})
		}
	}
	const perInsert = 400
	for start := 0; start < nInserts; start += perInsert {
		n := min(perInsert, nInserts-start)
		q := `INSERT INTO device_software (device_id, kind, name, arch, version, publisher, install_date, first_seen_at, version_since,
			removed_at, baseline) VALUES ` + strings.TrimSuffix(strings.Repeat("(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?), ", n), ", ")
		if err := exec(q, inserts[start*11:(start+n)*11]...); err != nil {
			return err
		}
	}
	if !baseline {
		for start := 0; start < len(changes); start += perInsert {
			part := changes[start:min(start+perInsert, len(changes))]
			var a []any
			for _, c := range part {
				a = append(a, dev, kind, c.g.name, c.g.arch, c.kind, c.from, c.to, at, prevAt, seq)
			}
			q := `INSERT INTO software_changes (device_id, kind, name, arch, change_kind, from_version, to_version, seen_at, prev_seen_at,
				inventory_seq) VALUES ` + strings.TrimSuffix(strings.Repeat("(?, ?, ?, ?, ?, ?, ?, ?, ?, ?), ", len(part)), ", ")
			if err := exec(q, a...); err != nil {
				return err
			}
		}
	}
	q := "UPDATE device_software_state SET inventory_seq = ?, seen_at = ?, truncated = ?, items = ? WHERE device_id = ? AND kind = ?"
	args := []any{seq, at, truncated, len(list), dev, kind}
	if baseline {
		q = "UPDATE device_software_state SET inventory_seq = ?, seen_at = ?, truncated = ?, items = ?, baseline_at = ? WHERE device_id = ? AND kind = ?"
		args = []any{seq, at, truncated, len(list), at, dev, kind}
	}
	return exec(q, args...)
}
