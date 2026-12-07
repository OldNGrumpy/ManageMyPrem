// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package patchstate

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// maxKBs bounds the updates.qfe list read from one inventory (the Windows client sends at most 2000).
const maxKBs = 5000

// osInfo is what the os and reboot_pending sections say (LLD Client 8.1: Linux os-release ID, VERSION_ID and the
// kernel release; Windows build {major, minor, build, ubr}, edition, display_version, product_name). The os section
// is free-form in the INVENTORY schema, so every value is type-checked and clipped here.
type osInfo struct {
	family, osID, version, build, edition, displayVersion, productName, kernel sql.NullString
}

func parseOS(o map[string]any) osInfo {
	i := osInfo{family: str(o, "family", 16), kernel: str(o, "kernel", 128), edition: str(o, "edition", 64),
		displayVersion: str(o, "display_version", 64), productName: str(o, "product_name", 128)}
	if b, ok := o["build"].(map[string]any); ok {
		maj, min, bld, ubr := num(b, "major"), num(b, "minor"), num(b, "build"), num(b, "ubr")
		i.version = nullStr(fmt.Sprintf("%d.%d", maj, min), true)
		i.build = nullStr(fmt.Sprintf("%d.%d.%d.%d", maj, min, bld, ubr), true)
	} else {
		i.osID, i.version = str(o, "id", 64), str(o, "version", 64)
	}
	return i
}

// Inventory updates device_os, device_os_history and device_kbs from the merged sections of an INVENTORY the
// intake just stored (in its transaction), or from inventory_latest (Backfill). An inventory whose seq isn't above
// the one processed is ignored. A section the inventory lacks keeps what is stored (a Windows client that couldn't
// read the hotfix list sends no updates section, which must not mark every KB removed).
func Inventory(ctx context.Context, tx *sql.Tx, deviceID string, seq, collectedAt int64, sections []byte) error {
	var secs map[string]any
	dec := json.NewDecoder(strings.NewReader(string(sections)))
	dec.UseNumber()
	if err := dec.Decode(&secs); err != nil {
		return nil // not an object: nothing to read (the intake stored what it verified)
	}
	if _, err := tx.ExecContext(ctx, "INSERT IGNORE INTO device_os (device_id, inventory_seq, collected_at) VALUES (?, 0, 0)", deviceID); err != nil {
		return err
	}
	var stored int64
	var old osInfo
	var kbsSeen bool
	if err := tx.QueryRowContext(ctx, "SELECT inventory_seq, version, build, kernel, kbs_seen FROM device_os WHERE device_id = ? FOR UPDATE",
		deviceID).Scan(&stored, &old.version, &old.build, &old.kernel, &kbsSeen); err != nil {
		return err
	}
	if seq <= stored {
		return nil
	}
	if _, err := tx.ExecContext(ctx, "UPDATE device_os SET inventory_seq = ?, collected_at = ? WHERE device_id = ?", seq, collectedAt, deviceID); err != nil {
		return err
	}
	if o, ok := secs["os"].(map[string]any); ok {
		n := parseOS(o)
		if _, err := tx.ExecContext(ctx, `UPDATE device_os SET family = ?, os_id = ?, version = ?, build = ?, edition = ?, display_version = ?,
			product_name = ?, kernel = ? WHERE device_id = ?`, n.family, n.osID, n.version, n.build, n.edition, n.displayVersion, n.productName,
			n.kernel, deviceID); err != nil {
			return err
		}
		// The first OS reading writes no history row.
		if (old.version.Valid || old.build.Valid || old.kernel.Valid) && (n.version != old.version || n.build != old.build || n.kernel != old.kernel) {
			if _, err := tx.ExecContext(ctx, `INSERT INTO device_os_history (device_id, at, old_version, new_version, old_build, new_build,
				old_kernel, new_kernel) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, deviceID, collectedAt, old.version, n.version, old.build, n.build,
				old.kernel, n.kernel); err != nil {
				return err
			}
		}
	}
	if rp, ok := secs["reboot_pending"].(map[string]any); ok {
		pending, _ := rp["pending"].(bool)
		sources := []string{}
		if l, ok := rp["sources"].([]any); ok {
			for _, s := range l {
				if s, ok := s.(string); ok && len(sources) < 32 {
					sources = append(sources, clip(s, 64))
				}
			}
		}
		if _, err := tx.ExecContext(ctx, "UPDATE device_os SET reboot_pending = ?, reboot_sources = ? WHERE device_id = ?",
			pending, jsonOf(sources), deviceID); err != nil {
			return err
		}
	}
	if u, ok := secs["updates"].(map[string]any); ok {
		if l, ok := u["qfe"].([]any); ok {
			return kbs(ctx, tx, deviceID, collectedAt, l, !kbsSeen)
		}
	}
	return nil
}

// kbs applies one updates.qfe list: new KBs get a row (baseline when this is the device's first list), listed ones
// are seen again (and no longer removed), unlisted ones are marked removed; then installed_job is linked.
func kbs(ctx context.Context, tx *sql.Tx, deviceID string, at int64, list []any, baseline bool) error {
	listed := map[string]bool{}
	for _, v := range list {
		s, _ := v.(string)
		s = strings.ToUpper(s)
		if reKB.MatchString(s) && len(listed) < maxKBs {
			listed[s] = true
		}
	}
	rows, err := tx.QueryContext(ctx, "SELECT kb, removed_at IS NULL FROM device_kbs WHERE device_id = ?", deviceID)
	if err != nil {
		return err
	}
	present := map[string]bool{} // kb → not removed
	for rows.Next() {
		var kb string
		var current bool
		if err := rows.Scan(&kb, &current); err != nil {
			rows.Close()
			return err
		}
		present[kb] = current
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var added, seen, gone []string
	for kb := range listed {
		if _, ok := present[kb]; ok {
			seen = append(seen, kb)
		} else {
			added = append(added, kb)
		}
	}
	for kb, current := range present {
		if current && !listed[kb] {
			gone = append(gone, kb)
		}
	}
	sort.Strings(added)
	exec := func(q string, args []any, kbs []string) error {
		for start := 0; start < len(kbs); start += 500 {
			part := kbs[start:min(start+500, len(kbs))]
			a := append([]any{}, args...)
			for _, kb := range part {
				a = append(a, kb)
			}
			if _, err := tx.ExecContext(ctx, q+" ("+marks(len(part))+")", a...); err != nil {
				return err
			}
		}
		return nil
	}
	if err := exec("UPDATE device_kbs SET last_seen_at = ?, removed_at = NULL WHERE device_id = ? AND kb IN", []any{at, deviceID}, seen); err != nil {
		return err
	}
	if err := exec("UPDATE device_kbs SET removed_at = ? WHERE device_id = ? AND removed_at IS NULL AND kb IN", []any{at, deviceID}, gone); err != nil {
		return err
	}
	for start := 0; start < len(added); start += 500 {
		part := added[start:min(start+500, len(added))]
		q := "INSERT INTO device_kbs (device_id, kb, first_seen_at, last_seen_at, baseline) VALUES " +
			strings.TrimSuffix(strings.Repeat("(?, ?, ?, ?, ?), ", len(part)), ", ")
		var a []any
		for _, kb := range part {
			a = append(a, deviceID, kb, at, at, baseline)
		}
		if _, err := tx.ExecContext(ctx, q, a...); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, "UPDATE device_os SET kbs_seen = 1 WHERE device_id = ?", deviceID); err != nil {
		return err
	}
	return linkKBs(ctx, tx, deviceID, nil)
}
