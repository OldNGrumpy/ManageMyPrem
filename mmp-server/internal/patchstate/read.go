// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package patchstate

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"mmp/server/internal/db"
)

// Device statuses (Fleet, StatusOf).
const (
	StatusMissingCritical = "missing_critical"
	StatusMissingSecurity = "missing_security"
	StatusScanTooOld      = "scan_too_old"
	StatusNeverScanned    = "never_scanned"
	StatusRestartPending  = "restart_pending"
	StatusUpToDate        = "up_to_date"
	StatusUnknown         = "unknown"
)

// Statuses lists the statuses in precedence order (StatusOf).
var Statuses = []string{StatusNeverScanned, StatusScanTooOld, StatusMissingCritical, StatusMissingSecurity, StatusRestartPending,
	StatusUnknown, StatusUpToDate}

// Scan is a device's newest successful scan.
type Scan struct {
	Kind           string // wua / pkg
	JobID          string
	ScannedAt      int64  // the RESULT's finished_at
	Source         string // wua source_used (wu, mu, wsus, ...; "" when not established) / pkg manager
	Endpoint       string // the WSUS URL, when source is wsus and known
	Critical       *int64 // nil: not applicable (pkg)
	Security       *int64 // nil: unknown (pkg with SecurityKnown false)
	Other, Total   int64
	Exact          bool  // false: truncated without counts, the numbers are lower bounds (only Listed rows known)
	Truncated      bool  // the list holds only the first rows
	Listed         int   // rows in the stored list
	SecurityKnown  *bool // nil for wua
	ChangedSince   int64 // > 0: an install finished after this scan; the list is stale until the next scan
	ReceivedAtUnix int64
}

// Failure is a device's newest failed scan (a failed, interrupted or refused run, or a finished one without valid
// structured). It never replaced the stored list.
type Failure struct {
	At     int64
	Reason string // the result's reason (timeout, update_server_unavailable, refresh_failed, ...) or a short phrase
	JobID  string
}

// DeviceRow is one device as the patch views show it.
type DeviceRow struct {
	DeviceID, Hostname string
	OSFamily           string // the device record's family (windows, ubuntu, ...)
	OS                 string // display text: "Windows 11 Pro 24H2", "ubuntu 24.04"; "" without an inventory
	Version            string // Linux VERSION_ID; Windows major.minor
	Build              string // Windows major.minor.build.ubr
	Edition            string
	DisplayVersion     string
	ProductName        string
	OSID               string // Linux os-release ID
	Kernel             string // Linux
	RebootPending      bool
	RebootKnown        bool     // the inventory had a reboot_pending section
	RebootSources      []string // e.g. cbs_reboot_pending, reboot-required
	InventoryAt        int64    // collected_at of the processed inventory; 0: none
	Scan               *Scan    // nil: never scanned successfully
	LastFailure        *Failure // nil: none
	Status             string
}

// Update is one listed missing update: wua fields or pkg fields by Kind.
type Update struct {
	Kind       string
	UpdateID   string // wua
	KB         string
	Title      string
	Severity   string // Critical, Important, Moderate, Low or "" (unrated)
	Categories []string
	Class      string // classification key (Class* constants), "" unknown; wua only
	Size       int64
	Reboot     string // never, always, may
	Name       string // pkg
	From, To   string
	Security   *bool // pkg; nil: unknown
}

// NeedsRestart says whether installing the update may require a restart (wua reboot always or may).
func (u Update) NeedsRestart() bool { return u.Reboot == "always" || u.Reboot == "may" }

// DeviceRef names a device missing an update.
type DeviceRef struct {
	DeviceID, Hostname string
	From               string // pkg: the installed version
}

// UpdateRow is one distinct missing update with the devices missing it (wua by update_id, pkg by
// manager + name + to version).
type UpdateRow struct {
	Update
	Manager string // pkg
	Devices []DeviceRef
}

// KB is one installed Windows update of a device.
type KB struct {
	KB           string
	FirstSeen    int64
	LastSeen     int64
	Baseline     bool  // present at the device's first inventory with a hotfix list
	RemovedAt    int64 // > 0: no longer listed
	InstalledJob string
	InstalledAt  int64 // that job's finished_at
}

// OSChange is one change of version, build or kernel.
type OSChange struct {
	At                     int64
	OldVersion, NewVersion string
	OldBuild, NewBuild     string
	OldKernel, NewKernel   string
}

// Repo is one Linux repository from the inventory's repos section (Common 5.13, N67).
type Repo struct {
	ID, Manager, URL, Class string
	Revision                int64
	SignedMetadata          bool
	AgeS                    int64
	Flags                   []string
}

// Day is a device's patch_daily row.
type Day struct {
	Day           string // YYYY-MM-DD (UTC)
	Kind          string
	Critical      *int64
	Security      *int64
	Other, Total  int64
	Exact         bool
	SecurityKnown *bool
}

// DeviceDetail is the device page's Updates tab.
type DeviceDetail struct {
	DeviceRow
	MaxAgeS int64
	Missing []Update
	KBs     []KB
	History []OSChange // newest first
	Repos   []Repo
	Days    []Day // the last 14 days with a scan, oldest first
}

// FleetDay is one day of the fleet trend: devices with a known scan that day (their newest scan on or before it,
// not older than the option), and of those how many missed critical or security updates.
type FleetDay struct {
	Day             string
	Scanned         int
	MissingCritical int // devices with critical updates missing
	MissingSecurity int // devices with critical or security updates missing
}

// FleetSummary counts the active devices per status and gives the last 14 days.
type FleetSummary struct {
	Devices  int
	ByStatus map[string]int
	Days     []FleetDay // oldest first, today last
}

// StatusOf computes a device's status. Precedence, first match wins:
//
//  1. never_scanned: no successful scan;
//  2. scan_too_old: the newest successful scan is older than maxAge (its counts are not trusted any more);
//  3. missing_critical: critical updates missing (Windows);
//  4. missing_security: security updates missing;
//  5. restart_pending: the inventory says a restart is pending;
//  6. unknown: Linux with security_known false and updates pending;
//  7. up_to_date: otherwise (only "other" updates may be missing: they don't change the status).
//
// An install that finished after the scan (ChangedSince) doesn't change the status; the views show it as a reason
// to scan again.
func StatusOf(r *DeviceRow, now time.Time, maxAge int64) string {
	s := r.Scan
	switch {
	case s == nil:
		return StatusNeverScanned
	case now.Unix()-s.ScannedAt > maxAge:
		return StatusScanTooOld
	case s.Critical != nil && *s.Critical > 0:
		return StatusMissingCritical
	case s.Security != nil && *s.Security > 0:
		return StatusMissingSecurity
	case r.RebootPending:
		return StatusRestartPending
	case s.Security == nil && s.Total > 0:
		return StatusUnknown
	}
	return StatusUpToDate
}

const rowSelect = `SELECT d.device_id, COALESCE(d.hostname_reported, ''), d.os_family,
	o.device_id IS NOT NULL, COALESCE(o.collected_at, 0), o.family, o.os_id, o.version, o.build, o.edition, o.display_version,
	o.product_name, o.kernel, o.reboot_pending, o.reboot_sources,
	s.scanned_at, s.kind, s.job_id, s.source, s.source_endpoint, s.n_critical, s.n_security, s.n_other, s.n_total, s.exact,
	s.truncated, s.security_known, s.changed_since, UNIX_TIMESTAMP(s.received_at), s.last_failed_at, s.last_failure, s.last_failed_job,
	(SELECT COUNT(*) FROM device_missing m WHERE m.device_id = d.device_id)
	FROM devices d LEFT JOIN device_os o ON o.device_id = d.device_id LEFT JOIN device_scan s ON s.device_id = d.device_id`

func scanRow(rows interface{ Scan(...any) error }) (*DeviceRow, error) {
	var r DeviceRow
	var hasOS bool
	var fam, osID, ver, build, ed, dv, pn, kernel, sources sql.NullString
	var reboot sql.NullBool
	var scanned, crit, sec, other, total, changed, failedAt sql.NullInt64
	var received sql.NullFloat64
	var kind, job, src, ep, failure, failedJob sql.NullString
	var exact, trunc, known sql.NullBool
	var listed int
	if err := rows.Scan(&r.DeviceID, &r.Hostname, &r.OSFamily, &hasOS, &r.InventoryAt, &fam, &osID, &ver, &build, &ed, &dv, &pn, &kernel,
		&reboot, &sources, &scanned, &kind, &job, &src, &ep, &crit, &sec, &other, &total, &exact, &trunc, &known, &changed, &received,
		&failedAt, &failure, &failedJob, &listed); err != nil {
		return nil, err
	}
	r.Version, r.Build, r.Edition, r.DisplayVersion, r.ProductName = ver.String, build.String, ed.String, dv.String, pn.String
	r.OSID, r.Kernel = osID.String, kernel.String
	r.RebootKnown, r.RebootPending = reboot.Valid, reboot.Bool
	if sources.Valid {
		json.Unmarshal([]byte(sources.String), &r.RebootSources)
	}
	if hasOS {
		r.OS = osText(fam.String, r)
	}
	if scanned.Valid {
		s := &Scan{Kind: kind.String, JobID: job.String, ScannedAt: scanned.Int64, Source: src.String, Endpoint: ep.String,
			Other: other.Int64, Total: total.Int64, Exact: exact.Bool, Truncated: trunc.Bool, Listed: listed, ChangedSince: changed.Int64,
			ReceivedAtUnix: int64(received.Float64)}
		if crit.Valid {
			s.Critical = &crit.Int64
		}
		if sec.Valid {
			s.Security = &sec.Int64
		}
		if known.Valid {
			s.SecurityKnown = &known.Bool
		}
		r.Scan = s
	}
	if failedAt.Valid {
		r.LastFailure = &Failure{At: failedAt.Int64, Reason: failure.String, JobID: failedJob.String}
	}
	return &r, nil
}

// osText is the short OS line: Windows product name and display version, Linux ID and version.
func osText(family string, r DeviceRow) string {
	var parts []string
	if family == "windows" {
		name := r.ProductName
		if name == "" {
			name = "Windows " + r.Version
		}
		parts = append(parts, name, r.DisplayVersion)
	} else {
		parts = append(parts, r.OSID, r.Version)
	}
	out := strings.TrimSpace(strings.Join(parts, " "))
	if out == "" {
		out = family
	}
	return out
}

// Fleet returns every active device with its patch state and status, ordered by hostname (two queries).
func Fleet(ctx context.Context, q db.Querier, now time.Time) ([]DeviceRow, error) {
	maxAge, err := Option(ctx, q)
	if err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, rowSelect+" WHERE d.state = 'active' ORDER BY d.hostname_reported, d.device_id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DeviceRow{}
	for rows.Next() {
		r, err := scanRow(rows)
		if err != nil {
			return nil, err
		}
		r.Status = StatusOf(r, now, maxAge)
		out = append(out, *r)
	}
	return out, rows.Err()
}

var severityRank = map[string]int{"Critical": 0, "Important": 1, "Moderate": 2, "Low": 3, "": 4}

// ByUpdate returns each distinct missing update of the active devices' stored lists with the devices missing it
// (one query): wua updates first, by severity, then by the number of devices; then pkg updates, security first.
func ByUpdate(ctx context.Context, q db.Querier) ([]UpdateRow, error) {
	rows, err := q.QueryContext(ctx, `SELECT m.kind, COALESCE(m.update_id, ''), COALESCE(m.kb, ''), COALESCE(m.title, ''),
		COALESCE(m.severity, ''), m.categories, COALESCE(m.classification, ''), COALESCE(m.size, 0), COALESCE(m.reboot, ''), COALESCE(m.name, ''),
		COALESCE(m.from_version, ''), COALESCE(m.to_version, ''), m.security, COALESCE(s.source, ''), d.device_id,
		COALESCE(d.hostname_reported, '')
		FROM device_missing m JOIN devices d ON d.device_id = m.device_id JOIN device_scan s ON s.device_id = m.device_id
		WHERE d.state = 'active' ORDER BY d.hostname_reported, d.device_id, m.ord`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byKey := map[string]*UpdateRow{}
	var order []*UpdateRow
	for rows.Next() {
		u, mgr, ref, err := scanUpdate(rows)
		if err != nil {
			return nil, err
		}
		key := "wua\x00" + u.UpdateID
		if u.Kind == KindPkg {
			key = "pkg\x00" + mgr + "\x00" + u.Name + "\x00" + u.To
		}
		row := byKey[key]
		if row == nil { // the first row gives title, classification and the other update fields
			row = &UpdateRow{Update: u, Manager: mgr}
			byKey[key] = row
			order = append(order, row)
		} else if row.Security == nil && u.Security != nil {
			row.Security = u.Security // one device knows it's a security update
		}
		row.Devices = append(row.Devices, ref)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.SliceStable(order, func(i, j int) bool {
		a, b := order[i], order[j]
		if a.Kind != b.Kind {
			return a.Kind == KindWUA
		}
		if a.Kind == KindWUA && severityRank[a.Severity] != severityRank[b.Severity] {
			return severityRank[a.Severity] < severityRank[b.Severity]
		}
		if a.Kind == KindPkg && isTrue(a.Security) != isTrue(b.Security) {
			return isTrue(a.Security)
		}
		if len(a.Devices) != len(b.Devices) {
			return len(a.Devices) > len(b.Devices)
		}
		if a.Kind == KindWUA {
			return a.Title < b.Title
		}
		return a.Name < b.Name
	})
	out := make([]UpdateRow, 0, len(order))
	for _, r := range order {
		out = append(out, *r)
	}
	return out, nil
}

func isTrue(b *bool) bool { return b != nil && *b }

func scanUpdate(rows *sql.Rows) (Update, string, DeviceRef, error) {
	var u Update
	var cats sql.NullString
	var sec sql.NullBool
	var mgr string
	var ref DeviceRef
	if err := rows.Scan(&u.Kind, &u.UpdateID, &u.KB, &u.Title, &u.Severity, &cats, &u.Class, &u.Size, &u.Reboot, &u.Name, &u.From, &u.To, &sec,
		&mgr, &ref.DeviceID, &ref.Hostname); err != nil {
		return u, "", ref, err
	}
	if cats.Valid {
		json.Unmarshal([]byte(cats.String), &u.Categories)
	}
	if sec.Valid {
		u.Security = &sec.Bool
	}
	ref.From = u.From
	return u, mgr, ref, nil
}

// ErrNotFound is an unknown device.
var ErrNotFound = errors.New("patchstate: no such device")

// Device returns one device's patch state with its list, KBs, OS history, repositories and the last 14 days.
func Device(ctx context.Context, q db.Querier, deviceID string, now time.Time) (*DeviceDetail, error) {
	maxAge, err := Option(ctx, q)
	if err != nil {
		return nil, err
	}
	r, err := scanRow(q.QueryRowContext(ctx, rowSelect+" WHERE d.device_id = ?", deviceID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.Status = StatusOf(r, now, maxAge)
	dd := &DeviceDetail{DeviceRow: *r, MaxAgeS: maxAge, Missing: []Update{}, KBs: []KB{}, History: []OSChange{}, Repos: []Repo{}, Days: []Day{}}

	rows, err := q.QueryContext(ctx, `SELECT m.kind, COALESCE(m.update_id, ''), COALESCE(m.kb, ''), COALESCE(m.title, ''),
		COALESCE(m.severity, ''), m.categories, COALESCE(m.classification, ''), COALESCE(m.size, 0), COALESCE(m.reboot, ''), COALESCE(m.name, ''),
		COALESCE(m.from_version, ''), COALESCE(m.to_version, ''), m.security, '', m.device_id, ''
		FROM device_missing m WHERE m.device_id = ? ORDER BY m.ord`, deviceID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		u, _, _, err := scanUpdate(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		dd.Missing = append(dd.Missing, u)
	}
	rows.Close()

	rows, err = q.QueryContext(ctx, `SELECT k.kb, k.first_seen_at, k.last_seen_at, k.baseline, COALESCE(k.removed_at, 0),
		COALESCE(k.installed_job, ''), COALESCE(i.finished_at, 0)
		FROM device_kbs k LEFT JOIN kb_installs i ON i.device_id = k.device_id AND i.kb = k.kb AND i.job_id = k.installed_job
		WHERE k.device_id = ? ORDER BY k.first_seen_at DESC, k.kb DESC`, deviceID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var k KB
		if err := rows.Scan(&k.KB, &k.FirstSeen, &k.LastSeen, &k.Baseline, &k.RemovedAt, &k.InstalledJob, &k.InstalledAt); err != nil {
			rows.Close()
			return nil, err
		}
		dd.KBs = append(dd.KBs, k)
	}
	rows.Close()

	rows, err = q.QueryContext(ctx, `SELECT at, COALESCE(old_version, ''), COALESCE(new_version, ''), COALESCE(old_build, ''),
		COALESCE(new_build, ''), COALESCE(old_kernel, ''), COALESCE(new_kernel, '') FROM device_os_history WHERE device_id = ?
		ORDER BY at DESC, id DESC LIMIT 100`, deviceID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var c OSChange
		if err := rows.Scan(&c.At, &c.OldVersion, &c.NewVersion, &c.OldBuild, &c.NewBuild, &c.OldKernel, &c.NewKernel); err != nil {
			rows.Close()
			return nil, err
		}
		dd.History = append(dd.History, c)
	}
	rows.Close()

	var sections sql.NullString
	err = q.QueryRowContext(ctx, "SELECT sections FROM inventory_latest WHERE device_id = ?", deviceID).Scan(&sections)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if sections.Valid {
		dd.Repos = repos(sections.String)
	}

	from := now.UTC().AddDate(0, 0, -13).Format(time.DateOnly)
	rows, err = q.QueryContext(ctx, `SELECT DATE_FORMAT(day, '%Y-%m-%d'), kind, n_critical, n_security, n_other, n_total, exact, security_known
		FROM patch_daily WHERE device_id = ? AND day >= ? ORDER BY day`, deviceID, from)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var x Day
		var crit, sec sql.NullInt64
		var known sql.NullBool
		if err := rows.Scan(&x.Day, &x.Kind, &crit, &sec, &x.Other, &x.Total, &x.Exact, &known); err != nil {
			return nil, err
		}
		if crit.Valid {
			x.Critical = &crit.Int64
		}
		if sec.Valid {
			x.Security = &sec.Int64
		}
		if known.Valid {
			x.SecurityKnown = &known.Bool
		}
		dd.Days = append(dd.Days, x)
	}
	return dd, rows.Err()
}

// repos reads the repos section of stored inventory sections (already schema-checked at intake).
func repos(sections string) []Repo {
	var secs struct {
		Repos []struct {
			ID             string   `json:"id"`
			Manager        string   `json:"manager"`
			URL            string   `json:"url"`
			Revision       int64    `json:"revision"`
			Class          string   `json:"class"`
			SignedMetadata bool     `json:"signed_metadata"`
			AgeS           int64    `json:"age_s"`
			Flags          []string `json:"freshness_flags"`
		} `json:"repos"`
	}
	out := []Repo{}
	if json.Unmarshal([]byte(sections), &secs) != nil {
		return out
	}
	for _, r := range secs.Repos {
		out = append(out, Repo{ID: r.ID, Manager: r.Manager, URL: r.URL, Class: r.Class, Revision: r.Revision, SignedMetadata: r.SignedMetadata,
			AgeS: r.AgeS, Flags: r.Flags})
	}
	return out
}

// Summary counts the active devices per status (as Fleet) and gives the last 14 days fleet-wide: for each day,
// each active device's newest scan on or before that day, if it isn't older than the option at the end of that day
// (four queries).
func Summary(ctx context.Context, q db.Querier, now time.Time) (*FleetSummary, error) {
	fleet, err := Fleet(ctx, q, now)
	if err != nil {
		return nil, err
	}
	return SummaryOf(ctx, q, now, fleet)
}

// SummaryOf is Summary for a fleet the caller has read already (three queries).
func SummaryOf(ctx context.Context, q db.Querier, now time.Time, fleet []DeviceRow) (*FleetSummary, error) {
	return SummaryOfDays(ctx, q, now, fleet, 14)
}

// SummaryOfDays is SummaryOf for the last n days (n >= 1): n entries, the last today (the report page asks for the
// period plus one, to have the day the period began). The cost is the same fixed number of queries; days older than
// the patch-status retention have no rows and so no known scans.
func SummaryOfDays(ctx context.Context, q db.Querier, now time.Time, fleet []DeviceRow, n int) (*FleetSummary, error) {
	if n < 1 {
		n = 1
	}
	maxAge, err := Option(ctx, q)
	if err != nil {
		return nil, err
	}
	sum := &FleetSummary{Devices: len(fleet), ByStatus: map[string]int{}}
	for _, s := range Statuses {
		sum.ByStatus[s] = 0
	}
	for _, r := range fleet {
		sum.ByStatus[r.Status]++
	}
	today := now.UTC().Truncate(24 * time.Hour)
	first := today.AddDate(0, 0, -(n - 1))
	lookback := first.Add(-time.Duration(maxAge) * time.Second)
	rows, err := q.QueryContext(ctx, `SELECT p.device_id, DATE_FORMAT(p.day, '%Y-%m-%d'), p.scanned_at, COALESCE(p.n_critical, 0),
		COALESCE(p.n_security, 0) FROM patch_daily p JOIN devices d ON d.device_id = p.device_id
		WHERE d.state = 'active' AND p.day >= ? ORDER BY p.device_id, p.day`, lookback.Format(time.DateOnly))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type point struct {
		day           string
		at, crit, sec int64
	}
	per := map[string][]point{}
	for rows.Next() {
		var dev string
		var p point
		if err := rows.Scan(&dev, &p.day, &p.at, &p.crit, &p.sec); err != nil {
			return nil, err
		}
		per[dev] = append(per[dev], p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for d := first; !d.After(today); d = d.AddDate(0, 0, 1) {
		fd := FleetDay{Day: d.Format(time.DateOnly)}
		end := d.AddDate(0, 0, 1).Unix()
		for _, pts := range per {
			var last *point
			for i := range pts {
				if pts[i].day <= fd.Day {
					last = &pts[i]
				}
			}
			if last == nil || end-last.at > maxAge {
				continue
			}
			fd.Scanned++
			if last.crit > 0 {
				fd.MissingCritical++
			}
			if last.crit > 0 || last.sec > 0 {
				fd.MissingSecurity++
			}
		}
		sum.Days = append(sum.Days, fd)
	}
	return sum, nil
}
