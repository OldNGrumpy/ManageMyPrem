// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package install

import (
	"database/sql"

	"mmp/client/executor/store"
	"mmp/common/baseline"
	"mmp/common/canon"
	"mmp/common/envelope"
	"mmp/common/payload"
	"mmp/common/policy"
	"mmp/common/refusal"
	"mmp/common/semantic"
)

// configItem installs a CONFIG_ITEM (LLD Client 5.2): the catalog threshold of its kind (log_filters change,
// egress_rules privileged) by signers trusted now, the schema and semantic checks, not revoked (config_digest). It is
// stored as available, like a TASK, and becomes active with a CATALOG that lists it.
func (in *Installer) configItem(tx *sql.Tx, raw []byte, o *envelope.Opened) error {
	pol, err := held(tx)
	if err != nil {
		return err
	}
	var ci payload.ConfigItem
	if code, path, err := o.DecodeChecked(&ci); code != refusal.OK {
		return refusef(code, "%v (%s)", err, path)
	}
	v, _ := canon.Parse(o.PayloadBytes)
	if code, path := semantic.Check("CONFIG_ITEM", v); code != refusal.OK {
		return refusef(code, "semantic check at %s", path)
	}
	if !configValid(o, &ci, pol) {
		return refusef(refusal.CatalogSig, "catalog signatures below the %s threshold of %s", payload.ConfigThreshold(ci.Kind), ci.Kind)
	}
	var n int
	tx.QueryRow("SELECT COUNT(*) FROM revoked_items WHERE kind = 'config_digest' AND ref = ?", o.DigestString()).Scan(&n)
	if n > 0 {
		return refusef(refusal.TaskRevoked, "config item revoked")
	}
	if _, err := tx.Exec(`INSERT INTO catalog_items (digest, kind, item_id, version, envelope, state, effective_risk, valid)
		VALUES (?, 'CONFIG_ITEM', ?, ?, ?, 'available', ?, 1) ON CONFLICT (digest) DO NOTHING`, o.DigestString(), ci.ItemID, ci.Version, raw,
		payload.ConfigThreshold(ci.Kind)); err != nil {
		return err
	}
	return in.tryActivate(tx)
}

func configValid(o *envelope.Opened, ci *payload.ConfigItem, pol *payload.Policy) bool {
	n := int64(len(o.ValidKeys(policy.CatalogKeys(pol))))
	return n >= 1 && n >= policy.CatalogThreshold(pol, payload.ConfigThreshold(ci.Kind))
}

// settings installs SETTINGS (Common 5.11, LLD Client 5.2): a current server job key, this device, a higher
// settings_version, baseline.ValidateSettings under the held baseline and classes, a log_filter_set that is an active
// log_filters CONFIG_ITEM; issued_at may raise the time high-water mark. Any violation refuses the whole document
// (E_BASELINE) and the previous settings stay. OnSettings applies it afterwards (collectors, egress rules).
func (in *Installer) settings(tx *sql.Tx, raw []byte, o *envelope.Opened) error {
	pol, err := held(tx)
	if err != nil {
		return err
	}
	var s payload.Settings
	if code, path, err := o.DecodeChecked(&s); code != refusal.OK {
		return refusef(code, "%v (%s)", err, path)
	}
	keys := map[string]envelope.Key{}
	for id, k := range policy.JobKeysAt(pol, s.IssuedAt) {
		keys[id] = k
	}
	if len(o.ValidKeys(keys)) < 1 {
		return refusef(refusal.SigThreshold, "SETTINGS not signed by a server job key valid at issued_at")
	}
	rec, err := store.Record(tx)
	if err != nil {
		return err
	}
	if rec == nil || rec.DeviceID != s.DeviceID {
		return refusef(refusal.Device, "SETTINGS for another device (or no device record)")
	}
	v, _, err := store.Object(tx, "SETTINGS")
	if err != nil {
		return err
	}
	if s.SettingsVersion <= v {
		return refusef(refusal.VersionRollback, "settings_version %d not above %d", s.SettingsVersion, v)
	}
	bl, err := store.Baseline(tx)
	if err != nil {
		return err
	}
	if err := baseline.ValidateSettings(bl, rec.Classes, &s); err != nil {
		return refusef(refusal.Baseline, "%v", err)
	}
	ds, _, err := store.ActiveConfig(tx, "log_filters")
	if err != nil {
		return err
	}
	found := false
	for _, d := range ds {
		found = found || d == s.LogFilterSet
	}
	if !found {
		return refusef(refusal.Baseline, "log_filter_set %s is not an active log_filters CONFIG_ITEM", s.LogFilterSet)
	}
	if err := in.raiseHW(tx, s.IssuedAt, pol.Time.ToleranceS); err != nil {
		return err
	}
	return store.SetObject(tx, "SETTINGS", s.SettingsVersion, o.DigestString(), raw, in.Now())
}
