// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package settings compiles, signs and stores each device's SETTINGS (LLD Server 6.2, Common 5.11): for each field
// the highest-priority group the device belongs to that sets it, else the global default; baseline.ValidateSettings;
// a new settings_version, signed with the server job key, only when the values change. An invalid result isn't
// published: the previous SETTINGS stay and alert settings_out_of_baseline names the field (no silent clamping).
// Static groups only (device IDs, admin tags, classes).
package settings

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"mmp/common/baseline"
	"mmp/common/canon"
	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/common/refusal"
	"mmp/server/internal/alerts"
	"mmp/server/internal/db"
	"mmp/server/internal/keys"
)

// Rule is a static group's membership rule: a device is a member when any entry matches.
type Rule struct {
	All       bool     `json:"all,omitempty"`
	DeviceIDs []string `json:"device_ids,omitempty"`
	Tags      []string `json:"tags,omitempty"`
	Classes   []string `json:"classes,omitempty"`
}

// Values are the SETTINGS fields a group may set (Common 5.11); absent = not set by this group. Collectors and
// start margins are set per entry.
type Values struct {
	MaintenanceWindowIDs []string                `json:"maintenance_window_ids,omitempty"`
	Reboot               *payload.RebootSettings `json:"reboot,omitempty"`
	Collectors           map[string]int64        `json:"collectors,omitempty"`
	ScanIntervalS        *int64                  `json:"scan_interval_s,omitempty"`
	Buffer               *payload.Buffer         `json:"buffer,omitempty"`
	LogFilterSet         string                  `json:"log_filter_set,omitempty"`
	UpdateSource         string                  `json:"update_source,omitempty"`
	StartMarginS         map[string]int64        `json:"start_margin_s,omitempty"`
}

// Group is one row of groups.
type Group struct {
	ID, Name string
	Priority int
	Rule     Rule
	Values   Values
}

// Groups lists the groups, highest priority first.
func Groups(ctx context.Context, q db.Querier) ([]Group, error) {
	rows, err := q.QueryContext(ctx, "SELECT group_id, name, priority, rule, settings FROM `groups` ORDER BY priority DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Group
	for rows.Next() {
		var g Group
		var rule, vals []byte
		if err := rows.Scan(&g.ID, &g.Name, &g.Priority, &rule, &vals); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(rule, &g.Rule); err != nil {
			return nil, fmt.Errorf("group %s rule: %w", g.Name, err)
		}
		if err := json.Unmarshal(vals, &g.Values); err != nil {
			return nil, fmt.Errorf("group %s settings: %w", g.Name, err)
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// Put creates or replaces a group by name.
func Put(ctx context.Context, tx *sql.Tx, name string, priority int, rule Rule, v Values, actor string) error {
	if name == "" {
		return errors.New("group: empty name")
	}
	rb, _ := json.Marshal(rule)
	vb, _ := json.Marshal(v)
	_, err := tx.ExecContext(ctx, "INSERT INTO `groups` (group_id, name, priority, rule, settings, updated_by, updated_at) VALUES (?, ?, ?, ?, ?, ?, NOW(6)) "+
		"ON DUPLICATE KEY UPDATE priority = VALUES(priority), rule = VALUES(rule), settings = VALUES(settings), updated_by = VALUES(updated_by), updated_at = NOW(6)",
		ids.NewUUIDv7(), name, priority, string(rb), string(vb), actor)
	return err
}

// Delete removes a group.
func Delete(ctx context.Context, tx *sql.Tx, name string) (bool, error) {
	res, err := tx.ExecContext(ctx, "DELETE FROM `groups` WHERE name = ?", name)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (r Rule) matches(dev *db.Device, tags []string) bool {
	if r.All || slices.Contains(r.DeviceIDs, dev.ID) {
		return true
	}
	for _, t := range r.Tags {
		if slices.Contains(tags, t) {
			return true
		}
	}
	for _, c := range r.Classes {
		if slices.Contains(dev.Classes, c) {
			return true
		}
	}
	return false
}

// Compiled is a device's effective settings before signing, with the group (or "default") behind each field.
type Compiled struct {
	Settings payload.Settings
	Sources  map[string]string
}

// ErrNoLogFilterSet: no active log_filters CONFIG_ITEM exists and no group names one, so no SETTINGS can be built
// (log_filter_set is required, Common 5.11).
var ErrNoLogFilterSet = errors.New("settings: no active log_filters CONFIG_ITEM to use as log_filter_set")

// Compile works out a device's settings (6.2 steps 1–2) under the current baseline.
func Compile(ctx context.Context, q db.Querier, deviceID string) (*Compiled, error) {
	dev, err := db.GetDevice(ctx, q, deviceID)
	if err != nil {
		return nil, err
	}
	bl, err := db.CurrentBaseline(ctx, q)
	if err != nil {
		return nil, err
	}
	var tags []string
	rows, err := q.QueryContext(ctx, "SELECT tag FROM device_tags WHERE device_id = ?", deviceID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var t string
		rows.Scan(&t)
		tags = append(tags, t)
	}
	rows.Close()
	groups, err := Groups(ctx, q)
	if err != nil {
		return nil, err
	}
	c := &Compiled{Sources: map[string]string{}}
	s := &c.Settings
	s.DeviceID, s.Collectors = deviceID, map[string]int64{}
	set := func(field, src string) { c.Sources[field] = src }
	for _, g := range groups { // highest priority first: the first group that sets a field wins
		if !g.Rule.matches(dev, tags) {
			continue
		}
		v := g.Values
		if v.MaintenanceWindowIDs != nil && s.MaintenanceWindowIDs == nil {
			s.MaintenanceWindowIDs = slices.Clone(v.MaintenanceWindowIDs)
			set("maintenance_window_ids", g.Name)
		}
		if v.Reboot != nil && s.Reboot == nil {
			r := *v.Reboot
			s.Reboot = &r
			set("reboot", g.Name)
		}
		for k, iv := range v.Collectors {
			if _, ok := s.Collectors[k]; !ok {
				s.Collectors[k] = iv
				set("collectors."+k, g.Name)
			}
		}
		if v.ScanIntervalS != nil && s.ScanIntervalS == 0 {
			s.ScanIntervalS = *v.ScanIntervalS
			set("scan_interval_s", g.Name)
		}
		if v.Buffer != nil && s.Buffer == (payload.Buffer{}) {
			s.Buffer = *v.Buffer
			set("buffer", g.Name)
		}
		if v.LogFilterSet != "" && s.LogFilterSet == "" {
			s.LogFilterSet = v.LogFilterSet
			set("log_filter_set", g.Name)
		}
		if v.UpdateSource != "" && s.UpdateSource == "" {
			s.UpdateSource = v.UpdateSource
			set("update_source", g.Name)
		}
		for k, m := range v.StartMarginS {
			if s.StartMarginS == nil {
				s.StartMarginS = map[string]int64{}
			}
			if _, ok := s.StartMarginS[k]; !ok {
				s.StartMarginS[k] = m
				set("start_margin_s."+k, g.Name)
			}
		}
	}
	// Global defaults.
	if s.MaintenanceWindowIDs == nil {
		s.MaintenanceWindowIDs = baseline.AllWindowIDs(bl, dev.Classes)
		set("maintenance_window_ids", "default")
	}
	for k, def := range baseline.DefaultCollectors {
		if _, ok := s.Collectors[k]; ok {
			continue
		}
		v := def
		if bl != nil { // the default is moved into every class's limits (a group value never is: no silent clamping)
			for _, cl := range dev.Classes {
				if l, ok := bl.Classes[cl].CollectorLimits[k]; ok {
					v = min(max(v, l.MinIntervalS), l.MaxIntervalS)
				}
			}
		}
		s.Collectors[k] = v
		set("collectors."+k, "default")
	}
	if s.ScanIntervalS == 0 {
		s.ScanIntervalS = baseline.DefaultScanInterval
		set("scan_interval_s", "default")
	}
	if s.Buffer == (payload.Buffer{}) && bl != nil {
		first := true
		for _, cl := range dev.Classes {
			if cb, ok := bl.Classes[cl]; ok {
				if first {
					s.Buffer, first = cb.Buffer, false
				}
				s.Buffer.MaxBytes, s.Buffer.MaxAgeS = min(s.Buffer.MaxBytes, cb.Buffer.MaxBytes), min(s.Buffer.MaxAgeS, cb.Buffer.MaxAgeS)
			}
		}
		set("buffer", "default")
	}
	if s.LogFilterSet == "" {
		d, err := ActiveLogFilterSet(ctx, q)
		if err != nil {
			return nil, err
		}
		s.LogFilterSet = d
		set("log_filter_set", "default")
	}
	return c, nil
}

// ActiveLogFilterSet is the default log_filter_set: the active log_filters CONFIG_ITEM imported first, by the
// generation that first activated it (ErrNoLogFilterSet when none).
func ActiveLogFilterSet(ctx context.Context, q db.Querier) (string, error) {
	gen, _, err := db.Latest(ctx, q, "CATALOG")
	if err != nil {
		return "", err
	}
	rows, err := q.QueryContext(ctx, `SELECT i.digest, i.envelope FROM catalog_active a JOIN catalog_items i ON i.digest = a.digest
		WHERE a.generation = ? AND i.kind = 'CONFIG_ITEM' ORDER BY i.first_generation, i.digest`, gen)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	for rows.Next() {
		var d string
		var env []byte
		if err := rows.Scan(&d, &env); err != nil {
			return "", err
		}
		var ci payload.ConfigItem
		if db.PayloadOf(env, &ci) == nil && ci.Kind == "log_filters" {
			return d, nil
		}
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	return "", ErrNoLogFilterSet
}

// ValuesHash is the SHA-256 (hex) of the JCS settings without device_id, settings_version and issued_at.
func ValuesHash(s payload.Settings) string {
	s.DeviceID, s.SettingsVersion, s.IssuedAt = "", 0, 0
	b, _ := canon.Marshal(s)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Outcome says what Publish did for one device.
type Outcome struct {
	Version int64  // the latest settings_version after the call (0: none)
	New     bool   // a new SETTINGS was signed
	Invalid string // the baseline violation, when the compiled settings weren't published
}

// Publisher signs and stores SETTINGS.
type Publisher struct {
	DB             *sql.DB
	Signer         keys.Signer
	InstallationID string
	Now            func() time.Time
}

// Publish runs 6.2 steps 3–5 for one device in one transaction.
func (p *Publisher) Publish(ctx context.Context, deviceID string) (Outcome, error) {
	var out Outcome
	err := db.Tx(ctx, p.DB, func(tx *sql.Tx) error {
		out = Outcome{}
		var latest int64
		var lastHash string
		err := tx.QueryRowContext(ctx, "SELECT settings_version, values_hash FROM device_settings WHERE device_id = ? ORDER BY settings_version DESC LIMIT 1 FOR UPDATE",
			deviceID).Scan(&latest, &lastHash)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		out.Version = latest
		// Server 11.4: after a restore the device may hold a newer version than the database.
		var held sql.NullString
		tx.QueryRowContext(ctx, "SELECT held FROM devices WHERE device_id = ?", deviceID).Scan(&held)
		var h payload.Held
		if held.Valid && json.Unmarshal([]byte(held.String), &h) == nil && h.Settings > latest {
			latest = h.Settings
		}
		c, err := Compile(ctx, tx, deviceID)
		if errors.Is(err, ErrNoLogFilterSet) {
			out.Invalid = err.Error()
			return nil
		}
		if err != nil {
			return err
		}
		dev, err := db.GetDevice(ctx, tx, deviceID)
		if err != nil {
			return err
		}
		bl, err := db.CurrentBaseline(ctx, tx)
		if err != nil {
			return err
		}
		if verr := baseline.ValidateSettings(bl, dev.Classes, &c.Settings); verr != nil {
			out.Invalid = verr.Error()
			field := verr.Error()
			if i := slices.Index([]byte(field), ':'); i > 0 {
				field = field[:i]
			}
			src := c.Sources[field]
			_, err := alerts.Raise(ctx, tx, "settings_out_of_baseline", "warning", deviceID, fmt.Sprintf("settings:%s:%s", deviceID, ValuesHash(c.Settings)),
				map[string]any{"device_id": deviceID, "violation": verr.Error(), "group": src})
			return err
		}
		if err := p.activeLogFilterSet(ctx, tx, c.Settings.LogFilterSet); err != nil {
			out.Invalid = err.Error()
			return nil
		}
		vh := ValuesHash(c.Settings)
		if vh == lastHash && latest == out.Version {
			return nil
		}
		s := c.Settings
		s.SettingsVersion, s.IssuedAt = latest+1, p.Now().Unix()
		env, err := envelope.New("SETTINGS", 1, p.InstallationID, s)
		if err != nil {
			return err
		}
		if err := p.Signer.SignEnvelope(env); err != nil {
			return err
		}
		raw, err := env.JSON()
		if err != nil {
			return err
		}
		o, code, oerr := envelope.Open(raw, p.InstallationID)
		if code != refusal.OK {
			return fmt.Errorf("settings: own envelope: %v", oerr)
		}
		srcs, _ := json.Marshal(c.Sources)
		if _, err := tx.ExecContext(ctx, `INSERT INTO device_settings (device_id, settings_version, digest, values_hash, envelope, sources, created_at)
			VALUES (?, ?, ?, ?, ?, ?, NOW(6))`, deviceID, s.SettingsVersion, o.DigestString(), vh, raw, string(srcs)); err != nil {
			return err
		}
		out.Version, out.New = s.SettingsVersion, true
		return db.Change(ctx, tx, deviceID, "settings")
	})
	return out, err
}

// activeLogFilterSet checks that the digest is an active log_filters CONFIG_ITEM (Common 5.11): the executor
// refuses SETTINGS whose log filter set it can't use.
func (p *Publisher) activeLogFilterSet(ctx context.Context, q db.Querier, d string) error {
	gen, _, err := db.Latest(ctx, q, "CATALOG")
	if err != nil {
		return err
	}
	var env []byte
	err = q.QueryRowContext(ctx, `SELECT i.envelope FROM catalog_active a JOIN catalog_items i ON i.digest = a.digest
		WHERE a.generation = ? AND a.digest = ? AND i.kind = 'CONFIG_ITEM'`, gen, d).Scan(&env)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("log_filter_set: %s is not an active CONFIG_ITEM", d)
	}
	if err != nil {
		return err
	}
	var ci payload.ConfigItem
	if db.PayloadOf(env, &ci); ci.Kind != "log_filters" {
		return fmt.Errorf("log_filter_set: %s is a %s item", d, ci.Kind)
	}
	return nil
}

// PublishAll runs Publish for every active device; it returns how many got new SETTINGS.
func (p *Publisher) PublishAll(ctx context.Context) (int, error) {
	rows, err := p.DB.QueryContext(ctx, "SELECT device_id FROM devices WHERE state = 'active' AND record_version > 0")
	if err != nil {
		return 0, err
	}
	var devs []string
	for rows.Next() {
		var d string
		rows.Scan(&d)
		devs = append(devs, d)
	}
	rows.Close()
	n := 0
	for _, d := range devs {
		o, err := p.Publish(ctx, d)
		if err != nil {
			return n, fmt.Errorf("device %s: %w", d, err)
		}
		if o.New {
			n++
		}
	}
	return n, nil
}

// Latest is the newest signed SETTINGS of a device: version and envelope (0, nil before any).
func Latest(ctx context.Context, q db.Querier, deviceID string) (int64, []byte, string, error) {
	var v int64
	var env []byte
	var src string
	err := q.QueryRowContext(ctx, "SELECT settings_version, envelope, sources FROM device_settings WHERE device_id = ? ORDER BY settings_version DESC LIMIT 1",
		deviceID).Scan(&v, &env, &src)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, "", nil
	}
	return v, env, src, err
}

// Members lists the active devices with a device record that the rule selects (schedules, 9.1), by device ID.
func Members(ctx context.Context, q db.Querier, r Rule) ([]string, error) {
	rows, err := q.QueryContext(ctx, "SELECT device_id FROM devices WHERE state = 'active' AND record_version > 0 ORDER BY device_id")
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	var out []string
	for _, id := range ids {
		dev, err := db.GetDevice(ctx, q, id)
		if err != nil {
			return nil, err
		}
		var tags []string
		tr, err := q.QueryContext(ctx, "SELECT tag FROM device_tags WHERE device_id = ?", id)
		if err != nil {
			return nil, err
		}
		for tr.Next() {
			var t string
			tr.Scan(&t)
			tags = append(tags, t)
		}
		tr.Close()
		if r.matches(dev, tags) {
			out = append(out, id)
		}
	}
	return out, nil
}
