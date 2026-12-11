// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package software

import (
	"context"
	"database/sql"
	"errors"
	"sort"
	"strings"
	"time"

	"mmp/server/internal/db"
)

// Read functions for the GUI (docs/patch-status.md "Installed software"). Every function is a fixed number of
// queries (no query per row); all of them read only active devices except Device and History, which read the one
// device asked for in any state. Times are Unix seconds from the device's own clock (collected_at, finished_at).
// Names, versions and publishers are device-reported text: show them escaped.

// ErrNotFound is an unknown device.
var ErrNotFound = errors.New("software: no such device")

// Limits for History, TitleHistory and Recent.
const (
	DefaultLimit = 200
	MaxLimit     = 1000
)

func limitOf(n int) int {
	switch {
	case n <= 0:
		return DefaultLimit
	case n > MaxLimit:
		return MaxLimit
	}
	return n
}

// VersionCount is one version of a title and how many active devices have it installed.
type VersionCount struct {
	Version string // "" for a program without DisplayVersion
	Devices int
}

// Title is one piece of software across the fleet (Fleet): a (kind, name), whatever its arch or source.
type Title struct {
	Kind        string // KindPkg or KindProgram
	Name        string
	Publisher   string         // programs: one of the publishers the devices report ("" if none)
	Devices     int            // active devices with any version installed
	Versions    []VersionCount // newest version first (Compare)
	FirstSeenAt int64          // the earliest first_seen_at on any of these devices
}

// FleetFilter narrows Fleet. Zero value: everything.
type FleetFilter struct {
	Kind   string // KindPkg, KindProgram or "" for both
	Search string // case-insensitive substring of the name; "" for all
}

// Fleet lists the software installed on the active devices, ordered by kind (pkg first) and name (two grouped
// queries over device_software).
func Fleet(ctx context.Context, q db.Querier, f FleetFilter) ([]Title, error) {
	where, args := " WHERE s.removed_at IS NULL", []any{}
	if f.Kind != "" {
		where += " AND s.kind = ?"
		args = append(args, f.Kind)
	}
	if f.Search != "" {
		where += " AND LOWER(s.name) LIKE ?"
		args = append(args, "%"+likeEscape(strings.ToLower(f.Search))+"%")
	}
	from := " FROM device_software s JOIN devices d ON d.device_id = s.device_id AND d.state = 'active'" + where
	rows, err := q.QueryContext(ctx, "SELECT s.kind, s.name, COUNT(DISTINCT s.device_id), MIN(s.first_seen_at), COALESCE(MAX(s.publisher), '')"+
		from+" GROUP BY s.kind, s.name", args...)
	if err != nil {
		return nil, err
	}
	byKey := map[[2]string]*Title{}
	var out []*Title
	for rows.Next() {
		t := &Title{}
		if err := rows.Scan(&t.Kind, &t.Name, &t.Devices, &t.FirstSeenAt, &t.Publisher); err != nil {
			rows.Close()
			return nil, err
		}
		byKey[[2]string{t.Kind, t.Name}] = t
		out = append(out, t)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = q.QueryContext(ctx, "SELECT s.kind, s.name, s.version, COUNT(DISTINCT s.device_id)"+from+" GROUP BY s.kind, s.name, s.version", args...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var k, n string
		var v VersionCount
		if err := rows.Scan(&k, &n, &v.Version, &v.Devices); err != nil {
			rows.Close()
			return nil, err
		}
		if t := byKey[[2]string{k, n}]; t != nil {
			t.Versions = append(t.Versions, v)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	res := make([]Title, 0, len(out))
	for _, t := range out {
		sort.Slice(t.Versions, func(i, j int) bool {
			if c := Compare(t.Versions[i].Version, t.Versions[j].Version); c != 0 {
				return c > 0
			}
			return t.Versions[i].Version > t.Versions[j].Version
		})
		res = append(res, *t)
	}
	sort.Slice(res, func(i, j int) bool {
		if res[i].Kind != res[j].Kind {
			return res[i].Kind == KindPkg
		}
		if a, b := strings.ToLower(res[i].Name), strings.ToLower(res[j].Name); a != b {
			return a < b
		}
		return res[i].Name < res[j].Name
	})
	return res, nil
}

func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// Item is one installed package or program of a device.
type Item struct {
	Kind         string
	Name         string
	Arch         string // pkg: architecture (amd64, all, x86_64, noarch, ...); program: source (hklm, hklm_wow6432)
	Version      string
	Publisher    string // programs
	InstallDate  string // programs: YYYYMMDD as the device reports it, "" if none
	FirstSeenAt  int64  // the device first had this (name, arch), any version
	VersionSince int64  // this version installed since (as seen by an inventory)
	Baseline     bool   // in the device's first list: installed before MMP saw it (FirstSeenAt is then the baseline time)
}

// Install is a device that has a title installed (Devices).
type Install struct {
	DeviceID, Hostname, OSFamily string
	Item
}

// Devices lists the active devices that have (kind, name) installed, one row per installed (arch, version), ordered
// by hostname (one query on ix_name).
func Devices(ctx context.Context, q db.Querier, kind, name string) ([]Install, error) {
	rows, err := q.QueryContext(ctx, `SELECT d.device_id, COALESCE(d.hostname_reported, ''), COALESCE(d.os_family, ''), `+itemCols+`
		FROM device_software s JOIN devices d ON d.device_id = s.device_id
		WHERE s.kind = ? AND s.name = ? AND s.removed_at IS NULL AND d.state = 'active'
		ORDER BY d.hostname_reported, d.device_id, s.arch, s.version`, kind, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Install{}
	for rows.Next() {
		var in Install
		if err := rows.Scan(append([]any{&in.DeviceID, &in.Hostname, &in.OSFamily}, itemDest(&in.Item)...)...); err != nil {
			return nil, err
		}
		out = append(out, in)
	}
	return out, rows.Err()
}

const itemCols = `s.kind, s.name, s.arch, s.version, COALESCE(s.publisher, ''), COALESCE(s.install_date, ''), s.first_seen_at,
	s.version_since, s.baseline`

func itemDest(it *Item) []any {
	return []any{&it.Kind, &it.Name, &it.Arch, &it.Version, &it.Publisher, &it.InstallDate, &it.FirstSeenAt, &it.VersionSince, &it.Baseline}
}

// ListState is what is known about one kind of list of a device.
type ListState struct {
	Kind         string
	InventorySeq int64
	SeenAt       int64 // collected_at of the newest processed list
	BaselineAt   int64 // collected_at of the first one (history starts here)
	Truncated    bool  // the newest list was cut by the client: some items may be missing, none was marked removed
	Items        int   // items in the newest list
}

// DeviceSoftware is one device's installed software.
type DeviceSoftware struct {
	DeviceID, Hostname string
	Lists              []ListState // empty: the device never sent a software list (an older client)
	Items              []Item      // installed now, by kind then name (case-insensitive), arch, version
}

// Device returns one device's installed software (three queries). ErrNotFound for an unknown device.
func Device(ctx context.Context, q db.Querier, deviceID string) (*DeviceSoftware, error) {
	out := &DeviceSoftware{DeviceID: deviceID, Lists: []ListState{}, Items: []Item{}}
	var host sql.NullString
	if err := q.QueryRowContext(ctx, "SELECT hostname_reported FROM devices WHERE device_id = ?", deviceID).Scan(&host); errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, err
	}
	out.Hostname = host.String
	rows, err := q.QueryContext(ctx, `SELECT kind, inventory_seq, seen_at, baseline_at, truncated, items FROM device_software_state
		WHERE device_id = ? AND inventory_seq > 0 ORDER BY kind`, deviceID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var l ListState
		if err := rows.Scan(&l.Kind, &l.InventorySeq, &l.SeenAt, &l.BaselineAt, &l.Truncated, &l.Items); err != nil {
			rows.Close()
			return nil, err
		}
		out.Lists = append(out.Lists, l)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = q.QueryContext(ctx, "SELECT "+itemCols+" FROM device_software s WHERE s.device_id = ? AND s.removed_at IS NULL", deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var it Item
		if err := rows.Scan(itemDest(&it)...); err != nil {
			return nil, err
		}
		out.Items = append(out.Items, it)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.Slice(out.Items, func(i, j int) bool {
		a, b := out.Items[i], out.Items[j]
		if a.Kind != b.Kind {
			return a.Kind == KindPkg
		}
		if x, y := strings.ToLower(a.Name), strings.ToLower(b.Name); x != y {
			return x < y
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Arch != b.Arch {
			return a.Arch < b.Arch
		}
		return a.Version < b.Version
	})
	return out, nil
}

// Change is one row of software history.
type Change struct {
	ID                 int64
	DeviceID, Hostname string
	Kind, Name, Arch   string
	Change             string // ChangeInstalled, ChangeUpgraded, ChangeDowngraded, ChangeChanged, ChangeRemoved
	From, To           string // From "" for installed, To "" for removed
	SeenAt             int64  // the inventory that showed the change
	PrevSeenAt         int64  // the inventory before it: the change happened in (PrevSeenAt, SeenAt]
	InventorySeq       int64
	// LikelyJob is the newest finished job of the device that changes this kind of software (pkg.upgrade for
	// packages, wua.install for programs) whose RESULT's finished_at is in (PrevSeenAt, SeenAt]; "" if none. "Likely":
	// MMP doesn't know which job changed what, only that one ran in between (the OS or a user may also have).
	LikelyJob    string
	LikelyAction string // pkg.upgrade or wua.install when LikelyJob is set
}

const changeSelect = `SELECT c.id, c.device_id, COALESCE(d.hostname_reported, ''), c.kind, c.name, c.arch, c.change_kind,
	COALESCE(c.from_version, ''), COALESCE(c.to_version, ''), c.seen_at, c.prev_seen_at, c.inventory_seq,
	COALESCE((SELECT j.job_id FROM software_jobs j WHERE j.device_id = c.device_id AND j.kind = c.kind AND j.finished_at > c.prev_seen_at
		AND j.finished_at <= c.seen_at ORDER BY j.finished_at DESC, j.job_id DESC LIMIT 1), '')
	FROM software_changes c `

func changes(ctx context.Context, q db.Querier, query string, args ...any) ([]Change, error) {
	rows, err := q.QueryContext(ctx, changeSelect+query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Change{}
	for rows.Next() {
		var c Change
		if err := rows.Scan(&c.ID, &c.DeviceID, &c.Hostname, &c.Kind, &c.Name, &c.Arch, &c.Change, &c.From, &c.To, &c.SeenAt, &c.PrevSeenAt,
			&c.InventorySeq, &c.LikelyJob); err != nil {
			return nil, err
		}
		if c.LikelyJob != "" {
			c.LikelyAction = map[string]string{KindPkg: "pkg.upgrade", KindProgram: "wua.install"}[c.Kind]
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// History returns one device's software changes, newest first (in the order they were processed, which follows the
// inventory seq), at most limit (DefaultLimit when <= 0, at most MaxLimit); before > 0 returns only changes with
// ID < before (paging: pass the last ID shown).
func History(ctx context.Context, q db.Querier, deviceID string, limit int, before int64) ([]Change, error) {
	return changes(ctx, q, `LEFT JOIN devices d ON d.device_id = c.device_id WHERE c.device_id = ? AND (? = 0 OR c.id < ?)
		ORDER BY c.id DESC LIMIT ?`, deviceID, before, before, limitOf(limit))
}

// TitleHistory returns the changes of one (kind, name) on the active devices, newest first (limit as History).
func TitleHistory(ctx context.Context, q db.Querier, kind, name string, limit int) ([]Change, error) {
	return changes(ctx, q, `JOIN devices d ON d.device_id = c.device_id AND d.state = 'active' WHERE c.kind = ? AND c.name = ?
		ORDER BY c.seen_at DESC, c.id DESC LIMIT ?`, kind, name, limitOf(limit))
}

// Recent returns the software changes of the active devices seen at or after since (Unix seconds), newest first
// (limit as History).
func Recent(ctx context.Context, q db.Querier, since int64, limit int) ([]Change, error) {
	return changes(ctx, q, `JOIN devices d ON d.device_id = c.device_id AND d.state = 'active' WHERE c.seen_at >= ?
		ORDER BY c.seen_at DESC, c.id DESC LIMIT ?`, since, limitOf(limit))
}

// ExportLimit is the most rows Export returns.
const ExportLimit = 100000

// Export returns software changes newest first for a file export: of one device (any state) when deviceID is set,
// else of the active devices; only those seen at or after since (Unix seconds); at most ExportLimit (the caller
// says when the result is cut: len == ExportLimit). Unlike History and Recent it has no page limit.
func Export(ctx context.Context, q db.Querier, deviceID string, since int64) ([]Change, error) {
	if deviceID != "" {
		return changes(ctx, q, `LEFT JOIN devices d ON d.device_id = c.device_id WHERE c.device_id = ? AND c.seen_at >= ?
			ORDER BY c.id DESC LIMIT ?`, deviceID, since, ExportLimit)
	}
	return changes(ctx, q, `JOIN devices d ON d.device_id = c.device_id AND d.state = 'active' WHERE c.seen_at >= ?
		ORDER BY c.seen_at DESC, c.id DESC LIMIT ?`, since, ExportLimit)
}

// DayCount is the number of software changes of the active devices seen on one UTC day, by kind of change.
type DayCount struct {
	Day                                                      string // YYYY-MM-DD (UTC)
	Installed, Upgraded, Downgraded, Changed, Removed, Total int
}

// DayCounts counts the changes of the active devices seen at or after since (Unix seconds) per UTC day, oldest first
// (one query); days without a change are left out. Only days still in the history can have counts: the history is
// pruned by software.Prune.
func DayCounts(ctx context.Context, q db.Querier, since int64) ([]DayCount, error) {
	rows, err := q.QueryContext(ctx, `SELECT FLOOR(c.seen_at / 86400), c.change_kind, COUNT(*) FROM software_changes c
		JOIN devices d ON d.device_id = c.device_id AND d.state = 'active' WHERE c.seen_at >= ?
		GROUP BY FLOOR(c.seen_at / 86400), c.change_kind ORDER BY 1`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DayCount
	for rows.Next() {
		var day int64
		var kind string
		var n int
		if err := rows.Scan(&day, &kind, &n); err != nil {
			return nil, err
		}
		d := time.Unix(day*86400, 0).UTC().Format(time.DateOnly)
		if len(out) == 0 || out[len(out)-1].Day != d {
			out = append(out, DayCount{Day: d})
		}
		c := &out[len(out)-1]
		c.Total += n
		switch kind {
		case ChangeInstalled:
			c.Installed += n
		case ChangeUpgraded:
			c.Upgraded += n
		case ChangeDowngraded:
			c.Downgraded += n
		case ChangeRemoved:
			c.Removed += n
		default:
			c.Changed += n
		}
	}
	return out, rows.Err()
}
