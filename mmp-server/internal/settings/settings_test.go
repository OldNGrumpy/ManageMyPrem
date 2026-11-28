// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package settings_test

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"mmp/common/devtrust"
	"mmp/common/envelope"
	"mmp/common/payload"
	"mmp/common/refusal"
	"mmp/server/internal/db"
	"mmp/server/internal/fixture"
	"mmp/server/internal/publish"
	"mmp/server/internal/settings"
)

const logFilters = `{"daily_cap_bytes":1048576,"max_entry_bytes":4096,"on_cap":"errors_only"}`

// Slice 9a (LLD Server 6.2, 6.1): CONFIG_ITEM import, at most one egress_rules item per catalog (N259), and SETTINGS
// compiled from groups by priority with global defaults, signed with the job key only when the values change, and
// not published (alert) when outside the baseline.
func TestSettings(t *testing.T) {
	f := fixture.New(t)
	ctx := context.Background()
	p := &settings.Publisher{DB: f.DB, Signer: f.JobKey, InstallationID: f.Installation, Now: time.Now}
	if o, err := p.Publish(ctx, f.DeviceID); err != nil || o.New || !strings.Contains(o.Invalid, "log_filters") {
		t.Fatalf("before a log_filters item: %+v %v", o, err)
	}
	item := func(kind, id, body string, keys ...[]byte) ([]byte, string) {
		env, _ := devtrust.Sign("CONFIG_ITEM", f.Installation, payload.ConfigItem{ItemID: id, Version: "1", Kind: kind, Body: json.RawMessage(body)}, f.Keys.CatalogKey())
		d, _ := devtrust.Digest(env)
		return env, d
	}
	lf, lfd := item("log_filters", "lab.logs", logFilters)
	eg, egd := item("egress_rules", "lab.egress", `{"internal_repos":[{"host":"mmp.example.test","cidrs":["192.168.77.0/24"],"ports":[443]}]}`)
	eg2, eg2d := item("egress_rules", "lab.egress2", `{"hosts":[{"host":"repo.example.com","ports":[443],"purpose":"x"}]}`)
	bad, _ := item("egress_rules", "lab.public", `{"internal_repos":[{"host":"x.lan","cidrs":["8.8.8.0/24"],"ports":[443]}]}`)
	f.Import(t, lf, eg, eg2)
	var re *publish.RefusedError
	if _, err := f.Importer.Import(ctx, bad, "test"); !errors.As(err, &re) {
		t.Fatalf("public CIDR imported: %v", err)
	}
	cat := func(gen int64, ds ...string) error {
		env, _ := f.Keys.Catalog(gen, time.Now().Unix()-10, append([]string{f.Tasks["lab.uptime"]}, ds...))
		_, err := f.Importer.Import(ctx, env, "test")
		return err
	}
	if err := cat(2, lfd, egd, eg2d); !errors.As(err, &re) || re.Code != refusal.Schema {
		t.Fatalf("two egress_rules items: %v", err)
	}
	if err := cat(2, lfd, egd); err != nil {
		t.Fatal(err)
	}
	// Defaults: every window of the class, the collector defaults within the limits, the active log filter set.
	o, err := p.Publish(ctx, f.DeviceID)
	if err != nil || !o.New || o.Version != 1 {
		t.Fatalf("first SETTINGS: %+v %v", o, err)
	}
	if o, _ := p.Publish(ctx, f.DeviceID); o.New {
		t.Fatal("unchanged values signed again")
	}
	_, env, src, _ := settings.Latest(ctx, f.DB, f.DeviceID)
	op, code, _ := envelope.Open(env, f.Installation)
	var s payload.Settings
	op.Decode(&s)
	if code != refusal.OK || s.LogFilterSet != lfd || strings.Join(s.MaintenanceWindowIDs, ",") != "always" || s.Collectors["health"] != 300 ||
		!strings.Contains(src, `"default"`) {
		t.Fatalf("defaults: %+v %s", s, src)
	}
	if len(op.ValidKeys(map[string]envelope.Key{f.JobKey.KeyID(): {ID: f.JobKey.KeyID(), Alg: "ed25519", Ed: f.JobKey.Public().(ed25519.PublicKey)}})) != 1 {
		t.Fatal("SETTINGS not signed by the job key")
	}
	// Groups: the higher priority wins per field.
	put := func(name string, prio int, rule settings.Rule, v settings.Values) {
		if err := db.Tx(ctx, f.DB, func(tx *sql.Tx) error { return settings.Put(ctx, tx, name, prio, rule, v, "test") }); err != nil {
			t.Fatal(err)
		}
	}
	h120 := int64(120)
	put("all", 10, settings.Rule{All: true}, settings.Values{Collectors: map[string]int64{"health": 600}, ScanIntervalS: &h120})
	put("lab", 20, settings.Rule{Classes: []string{"lab"}}, settings.Values{Collectors: map[string]int64{"health": 120}})
	o, _ = p.Publish(ctx, f.DeviceID)
	_, env, src, _ = settings.Latest(ctx, f.DB, f.DeviceID)
	db.PayloadOf(env, &s)
	if !o.New || o.Version != 2 || s.Collectors["health"] != 120 || s.ScanIntervalS != 120 || !strings.Contains(src, `"collectors.health":"lab"`) {
		t.Fatalf("groups: %+v %+v %s", o, s, src)
	}
	// Outside the baseline: not published, alert raised, previous SETTINGS stay.
	put("bad", 30, settings.Rule{DeviceIDs: []string{f.DeviceID}}, settings.Values{MaintenanceWindowIDs: []string{"nope"}})
	o, _ = p.Publish(ctx, f.DeviceID)
	var n int
	f.DB.QueryRow("SELECT COUNT(*) FROM alerts WHERE kind = 'settings_out_of_baseline' AND device_id = ?", f.DeviceID).Scan(&n)
	if o.New || o.Version != 2 || !strings.Contains(o.Invalid, "maintenance_window_ids") || n != 1 {
		t.Fatalf("invalid group: %+v alerts %d", o, n)
	}
	if ok, _ := deleteGroup(ctx, f.DB, "bad"); !ok {
		t.Fatal("delete")
	}
	if o, _ := p.Publish(ctx, f.DeviceID); o.New {
		t.Fatalf("back to the signed values: %+v", o)
	}
}

func deleteGroup(ctx context.Context, d *sql.DB, name string) (bool, error) {
	var ok bool
	err := db.Tx(ctx, d, func(tx *sql.Tx) (err error) { ok, err = settings.Delete(ctx, tx, name); return })
	return ok, err
}
