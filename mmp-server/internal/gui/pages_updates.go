// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"mmp/common/payload"
	"mmp/server/internal/devlist"
	"mmp/server/internal/patchstate"
	"mmp/server/internal/software"
)

// The patch status pages: Updates (the fleet by device and by update), the device page's Updates tab and the
// "scan too old" option. Everything shown comes from package patchstate, which keeps only what the server verified
// against the device's executor key; this file only words it. Host names, update titles, package names and
// repository URLs come from devices: they go through html/template as text and never into an attribute.

// updateMaxRows caps the By update table; the filter finds the rest.
const updateMaxRows = 500

// dash is shown where a number doesn't apply.
const dash = "–"

// statusOrder is the order the By device view lists statuses in: what needs action first.
var statusOrder = map[string]int{patchstate.StatusMissingCritical: 0, patchstate.StatusMissingSecurity: 1, patchstate.StatusScanTooOld: 2,
	patchstate.StatusNeverScanned: 3, patchstate.StatusUnknown: 4, patchstate.StatusRestartPending: 5, patchstate.StatusUpToDate: 6}

// ago writes the age of a time as "5 days ago".
func ago(now, t int64) string { return humanDuration(now-t) + " ago" }

// reasonText makes a result's reason code readable: "update_server_unavailable" becomes "update server unavailable".
func reasonText(r string) string {
	if r == "" {
		return "no reason given"
	}
	return strings.ReplaceAll(r, "_", " ")
}

// sourceText names where a scan looked for updates.
func sourceText(s *patchstate.Scan) string {
	if s == nil {
		return dash
	}
	switch s.Source {
	case "":
		return dash
	case "wu":
		return "Windows Update"
	case "mu":
		return "Microsoft Update"
	case "wsus":
		return "WSUS"
	case "wufb-gpo":
		return "Update for Business (policy)"
	case "wufb-mdm":
		return "Update for Business (MDM)"
	}
	return s.Source
}

// countCell writes one count: a dash where it doesn't apply, the number with a plus where it is only a lower bound.
func countCell(v *int64, exact bool) string {
	if v == nil {
		return dash
	}
	t := strconv.FormatInt(*v, 10)
	if !exact {
		t += "+"
	}
	return t
}

// securityCell is countCell for the security column: "unknown" where the package manager can't tell.
func securityCell(s *patchstate.Scan) string {
	switch {
	case s == nil:
		return dash
	case s.Security == nil && s.SecurityKnown != nil && !*s.SecurityKnown:
		return "unknown"
	}
	return countCell(s.Security, s.Exact)
}

func restartCell(r *patchstate.DeviceRow) string {
	switch {
	case !r.RebootKnown:
		return dash
	case r.RebootPending:
		return "Pending"
	}
	return "No"
}

// whyLines are the reason lines under a device's status phrase.
func whyLines(r *patchstate.DeviceRow, now int64) []string {
	var out []string
	sc := r.Scan
	switch r.Status {
	case patchstate.StatusNeverScanned:
		if r.LastFailure != nil {
			out = append(out, "The latest scan failed: "+reasonText(r.LastFailure.Reason))
		} else {
			out = append(out, "No scan has finished yet")
		}
		return out
	case patchstate.StatusScanTooOld:
		out = append(out, "Last scan "+ago(now, sc.ScannedAt))
	case patchstate.StatusRestartPending:
		if len(r.RebootSources) > 0 {
			out = append(out, "Waiting for a restart: "+strings.Join(r.RebootSources, ", "))
		}
	case patchstate.StatusUnknown:
		out = append(out, "The repositories don't say which updates are security updates")
	}
	if sc.Truncated && r.Status != patchstate.StatusScanTooOld {
		if sc.Exact {
			out = append(out, fmt.Sprintf("First %d of %d listed", sc.Listed, sc.Total))
		} else {
			out = append(out, fmt.Sprintf("First %d listed, more are missing", sc.Listed))
		}
	}
	if sc.ChangedSince > 0 {
		out = append(out, "Installed since the scan – scan again")
	}
	if r.LastFailure != nil && r.LastFailure.At > sc.ScannedAt {
		out = append(out, "The latest scan failed: "+reasonText(r.LastFailure.Reason))
	}
	return out
}

// osLines are a device's OS text and, under it, the build (Windows) or kernel (Linux).
func osLines(r *patchstate.DeviceRow) (text, sub string) {
	text = r.OS
	if text == "" {
		return "No inventory yet", ""
	}
	switch {
	case r.Build != "":
		sub = "build " + r.Build
	case r.Kernel != "":
		sub = "kernel " + r.Kernel
	}
	return text, sub
}

// ---- the Updates page

type fleetRow struct {
	patchstate.DeviceRow
	Crit, Sec, Other, Restart string
	Why                       []string
	OSText, OSSub             string
	Source, Endpoint          string
	ScanAgo                   string
}

type hostLink struct{ ID, Name string }

type updateView struct {
	Title, Sub      string
	SevKey, Kind    string
	Restart         string
	N               int
	Hosts           []hostLink
	More            int
	IsPkg, Security bool
	Class           string // the classification label of a Windows update; "" unknown or a package
}

type chipLink struct {
	Label, Href string
	On          bool
	N           int
}

// clsOption is one entry of the classification filter list; the keys are fixed by the code.
type clsOption struct {
	Key, Label string
	On         bool
}

type updatesPage struct {
	View, Filter, Q string
	Cls             string // the validated classification key of the filter, "" none
	ClsOptions      []clsOption
	ViewChips       []chipLink
	FilterChips     []chipLink
	Devices         []fleetRow
	Updates         []updateView
	UpdatesTotal    int
	Truncated       bool
	TooOldDevices   int
	AgeDays         string
	CSVHref         string // the export of what the page shows, with the same filters
}

func chipHref(view, filter, q, cls string) string {
	v := url.Values{}
	if view == "update" {
		v.Set("view", "update")
	}
	if filter != "" {
		v.Set("f", filter)
	}
	if q != "" {
		v.Set("q", q)
	}
	if cls != "" {
		v.Set("cls", cls)
	}
	if len(v) == 0 {
		return "/updates"
	}
	return "/updates?" + v.Encode()
}

// daysText writes seconds as days for the option: "3", "1.5".
func daysText(secs int64) string {
	return strconv.FormatFloat(float64(secs)/86400, 'f', -1, 64)
}

func containsFold(hay, needle string) bool {
	return strings.Contains(strings.ToLower(hay), strings.ToLower(needle))
}

func (s *Server) updatesCount(ctx context.Context) int {
	fleet, err := patchstate.Fleet(ctx, s.DB, s.now())
	if err != nil {
		return 0
	}
	n := 0
	for _, r := range fleet {
		if r.Status != patchstate.StatusUpToDate {
			n++
		}
	}
	return n
}

func (s *Server) updates(w http.ResponseWriter, r *http.Request) {
	p, _, err := s.updatesData(r)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	s.render(w, r, "updates", "Updates", "updates", p)
}

// fleetRowOf words one device of the By device table.
func fleetRowOf(d patchstate.DeviceRow, now time.Time) fleetRow {
	fr := fleetRow{DeviceRow: d, Restart: restartCell(&d), Why: whyLines(&d, now.Unix()), Source: sourceText(d.Scan), Crit: dash, Sec: dash, Other: dash}
	fr.OSText, fr.OSSub = osLines(&d)
	if sc := d.Scan; sc != nil {
		fr.Crit, fr.Sec, fr.Other = countCell(sc.Critical, sc.Exact), securityCell(sc), countCell(&sc.Other, sc.Exact)
		fr.Endpoint = sc.Endpoint
		fr.ScanAgo = ago(now.Unix(), sc.ScannedAt)
	}
	return fr
}

// updatesData reads what the Updates page and its CSV export show, with the filters of the request (view, f, q, cls).
// The second result is the By update rows that match, all of them: the page cuts them at updateMaxRows and names at
// most 5 hosts per row, the export doesn't.
func (s *Server) updatesData(r *http.Request) (updatesPage, []patchstate.UpdateRow, error) {
	ctx, now := r.Context(), s.now()
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	view := "device"
	if r.URL.Query().Get("view") == "update" {
		view = "update"
	}
	filter := r.URL.Query().Get("f")
	var full []patchstate.UpdateRow
	fleet, err := patchstate.Fleet(ctx, s.DB, now)
	if err != nil {
		return updatesPage{}, nil, err
	}
	ups, err := patchstate.ByUpdate(ctx, s.DB)
	if err != nil {
		return updatesPage{}, nil, err
	}
	maxAge, err := patchstate.Option(ctx, s.DB)
	if err != nil {
		return updatesPage{}, nil, err
	}
	status := map[string]string{}
	tooOld := 0
	for _, d := range fleet {
		status[d.DeviceID] = d.Status
		if d.Status == patchstate.StatusScanTooOld {
			tooOld++
		}
	}
	p := updatesPage{View: view, Q: q, AgeDays: daysText(maxAge), TooOldDevices: tooOld}

	// The update list leaves out devices whose newest scan is too old: that list is no longer trusted.
	missing := map[string][]string{} // device -> its listed updates' searchable text
	var rows []patchstate.UpdateRow
	for _, u := range ups {
		var devs []patchstate.DeviceRef
		for _, d := range u.Devices {
			if status[d.DeviceID] == patchstate.StatusScanTooOld {
				continue
			}
			devs = append(devs, d)
			missing[d.DeviceID] = append(missing[d.DeviceID], u.KB+" "+u.Title+" "+u.Name)
		}
		if len(devs) > 0 {
			u.Devices = devs
			rows = append(rows, u)
		}
	}

	if view == "device" {
		valid := map[string]bool{"": true, "critical": true, "security": true, "restart": true, "old": true, "never": true, "uptodate": true, "unknown": true}
		if !valid[filter] {
			filter = ""
		}
		p.Filter = filter
		var all []fleetRow
		counts := map[string]int{}
		for _, d := range fleet {
			counts[""]++
			if d.Status == patchstate.StatusMissingCritical {
				counts["critical"]++
			}
			if d.Status == patchstate.StatusMissingCritical || d.Status == patchstate.StatusMissingSecurity {
				counts["security"]++
			}
			if d.RebootPending {
				counts["restart"]++
			}
			if d.Status == patchstate.StatusScanTooOld {
				counts["old"]++
			}
			if d.Status == patchstate.StatusNeverScanned {
				counts["never"]++
			}
			if d.Status == patchstate.StatusUpToDate {
				counts["uptodate"]++
			}
			if d.Status == patchstate.StatusUnknown {
				counts["unknown"]++
			}
			keep := false
			switch filter {
			case "":
				keep = true
			case "critical":
				keep = d.Status == patchstate.StatusMissingCritical
			case "security":
				keep = d.Status == patchstate.StatusMissingCritical || d.Status == patchstate.StatusMissingSecurity
			case "restart":
				keep = d.RebootPending
			case "old":
				keep = d.Status == patchstate.StatusScanTooOld
			case "never":
				keep = d.Status == patchstate.StatusNeverScanned
			case "uptodate":
				keep = d.Status == patchstate.StatusUpToDate
			case "unknown":
				keep = d.Status == patchstate.StatusUnknown
			}
			if !keep {
				continue
			}
			fr := fleetRowOf(d, now)
			if q != "" {
				hay := strings.Join([]string{d.Hostname, d.OS, d.Build, d.Kernel, fr.Source, stateOf(d.Status).Phrase, strings.Join(missing[d.DeviceID], " ")}, " ")
				if !containsFold(hay, q) {
					continue
				}
			}
			all = append(all, fr)
		}
		sort.SliceStable(all, func(i, j int) bool { return statusOrder[all[i].Status] < statusOrder[all[j].Status] })
		p.Devices = all
		for _, c := range []struct{ key, label string }{{"", "All"}, {"critical", "Missing critical security"}, {"security", "Missing security"},
			{"restart", "Restart pending"}, {"old", "Scan too old"}, {"never", "Never scanned"}, {"unknown", "Security unknown"}, {"uptodate", "Up to date"}} {
			p.FilterChips = append(p.FilterChips, chipLink{Label: c.label, Href: chipHref(view, c.key, q, ""), On: c.key == filter, N: counts[c.key]})
		}
		p.ViewChips = []chipLink{{Label: "By device", Href: chipHref("device", filter, q, ""), On: true, N: len(fleet)},
			{Label: "By update", Href: chipHref("update", "", q, ""), N: len(rows)}}
	} else {
		valid := map[string]bool{"": true, "critical": true, "security": true, "restart": true}
		if !valid[filter] {
			filter = ""
		}
		p.Filter = filter
		// The classification filter: a value outside the fixed key list is no filter. Packages have no classification,
		// so they are hidden while one is set.
		cls := r.URL.Query().Get("cls")
		if !slices.Contains(patchstate.Classifications, cls) {
			cls = ""
		}
		p.Cls = cls
		p.ClsOptions = append(p.ClsOptions, clsOption{Label: "All classifications", On: cls == ""})
		for _, k := range patchstate.Classifications {
			p.ClsOptions = append(p.ClsOptions, clsOption{Key: k, Label: patchstate.ClassificationLabel(k), On: k == cls})
		}
		counts := map[string]int{}
		var out []updateView
		for _, u := range rows {
			if cls != "" && (u.Kind == patchstate.KindPkg || u.Class != cls) {
				continue
			}
			isSec := isSecurityUpdate(u)
			counts[""]++
			if u.Severity == "Critical" {
				counts["critical"]++
			}
			if isSec {
				counts["security"]++
			}
			if u.NeedsRestart() {
				counts["restart"]++
			}
			switch filter {
			case "critical":
				if u.Severity != "Critical" {
					continue
				}
			case "security":
				if !isSec {
					continue
				}
			case "restart":
				if !u.NeedsRestart() {
					continue
				}
			}
			uv, hay := viewOfUpdate(u, isSec, 5)
			if q != "" && !containsFold(strings.Join(hay, " "), q) {
				continue
			}
			out = append(out, uv)
			full = append(full, u)
		}
		p.UpdatesTotal = len(out)
		if len(out) > updateMaxRows {
			out, p.Truncated = out[:updateMaxRows], true
		}
		p.Updates = out
		for _, c := range []struct{ key, label string }{{"", "All"}, {"critical", "Critical security updates"}, {"security", "Security updates"}, {"restart", "Needs restart"}} {
			p.FilterChips = append(p.FilterChips, chipLink{Label: c.label, Href: chipHref(view, c.key, q, cls), On: c.key == filter, N: counts[c.key]})
		}
		p.ViewChips = []chipLink{{Label: "By device", Href: chipHref("device", "", q, ""), N: len(fleet)},
			{Label: "By update", Href: chipHref("update", filter, q, cls), On: true, N: counts[""]}}
	}
	p.CSVHref = strings.Replace(chipHref(view, p.Filter, q, p.Cls), "/updates", "/updates.csv", 1)
	return p, full, nil
}

// isSecurityUpdate says whether a missing update counts as a security update: a Windows update with a severity, a
// package the repositories mark as security.
func isSecurityUpdate(u patchstate.UpdateRow) bool { return patchstate.IsSecurityUpdate(u) }

// viewOfUpdate words one row of the By update table, and returns the text a filter searches; at most maxHosts hosts
// are linked.
func viewOfUpdate(u patchstate.UpdateRow, isSec bool, maxHosts int) (updateView, []string) {
	uv := updateView{N: len(u.Devices), IsPkg: u.Kind == patchstate.KindPkg, Security: isSec}
	var hay []string
	if uv.IsPkg {
		uv.Title, uv.Kind, uv.Restart = u.Name, u.Manager, dash
		uv.Sub = "to " + u.To
		if froms := distinctFrom(u.Devices); len(froms) == 1 {
			uv.Sub = froms[0] + " → " + u.To
		}
		switch {
		case u.Security == nil:
			uv.SevKey = "unknown"
		case *u.Security:
			uv.SevKey = "security"
		default:
			uv.SevKey = "other"
		}
		hay = append(hay, u.Name, u.To, u.Manager)
	} else {
		uv.Title, uv.Kind = u.Title, "Windows"
		uv.Class = patchstate.ClassificationLabel(u.Class)
		uv.Sub = u.KB
		if uv.Sub == "" {
			uv.Sub = u.UpdateID
		}
		uv.SevKey = "unrated"
		if u.Severity != "" {
			uv.SevKey = strings.ToLower(u.Severity)
		}
		uv.Restart = map[string]string{"always": "Yes", "may": "Maybe", "never": "No"}[u.Reboot]
		if uv.Restart == "" {
			uv.Restart = dash
		}
		hay = append(hay, u.Title, u.KB, u.UpdateID)
	}
	for i, d := range u.Devices {
		hay = append(hay, d.Hostname)
		if i < maxHosts {
			uv.Hosts = append(uv.Hosts, hostLink{d.DeviceID, d.Hostname})
		}
	}
	uv.More = len(u.Devices) - len(uv.Hosts)
	return uv, hay
}

func distinctFrom(devs []patchstate.DeviceRef) []string {
	seen := map[string]bool{}
	var out []string
	for _, d := range devs {
		if !seen[d.From] {
			seen[d.From] = true
			out = append(out, d.From)
		}
	}
	return out
}

// ---- the task a "scan" or "install" button leads to

// patchAction is the built-in action behind the two buttons of the Updates page and the device page: do is scan or
// install, the family of the devices picks Windows Update or the package manager. "" when the devices mix both.
func patchAction(do string, families []string) string {
	win := 0
	for _, f := range families {
		if f == "windows" {
			win++
		}
	}
	var pair [2]string
	switch do {
	case "scan":
		pair = [2]string{"wua.scan", "pkg.list_updates"}
	case "install":
		pair = [2]string{"wua.install", "pkg.upgrade"}
	default:
		return ""
	}
	switch {
	case len(families) == 0:
		return ""
	case win == len(families):
		return pair[0]
	case win == 0:
		return pair[1]
	}
	return ""
}

// presetTask chooses the task for the New job form: the one active catalog task that does the built-in action and
// covers every chosen device's OS. It also returns the parameters that make an install a security install. note says
// what happened, for the form.
func (s *Server) presetTask(tasks []taskOpt, do string, devs []devlist.Device) (digest, params, note string) {
	if do != "scan" && do != "install" {
		return
	}
	var families []string
	for _, d := range devs {
		families = append(families, d.OSFamily)
	}
	action := patchAction(do, families)
	what := "scan for updates"
	if do == "install" {
		what = "install security updates"
	}
	if action == "" {
		return "", "", "To " + what + ", choose the devices of one kind: Windows devices and Linux devices need different tasks."
	}
	var match []taskOpt
	for _, t := range tasks {
		if t.Action != action {
			continue
		}
		ok := true
		for _, f := range families {
			found := false
			for _, tf := range t.Families {
				found = found || tf == f
			}
			ok = ok && found
		}
		if ok {
			match = append(match, t)
		}
	}
	if len(match) != 1 {
		return "", "", fmt.Sprintf("To %s, choose a task: the catalog has %d active tasks with the built-in action %s for these devices.", what, len(match), action)
	}
	t := match[0]
	if do == "install" {
		switch {
		case t.AllSecurity:
			params = "all_security=true"
		case t.ScopeSecurity:
			params = "scope=security"
		}
	}
	name := t.Name
	if name == "" {
		name = t.ID
	}
	return t.Digest, params, "Chosen for you: " + name + ", the only active task with the built-in action " + action + " for these devices. Check it and the devices below."
}

// taskTraits reads what the New job form needs from a catalog task.
func taskTraits(t *taskOpt, tk *payload.Task) {
	t.Kind, t.Action = tk.Kind, tk.Action
	for _, o := range tk.OS {
		t.Families = append(t.Families, o.Family)
	}
	if sp, ok := tk.Params["all_security"]; ok && sp.Type == "bool" {
		t.AllSecurity = true
	}
	if sp, ok := tk.Params["scope"]; ok {
		for _, e := range sp.Enum {
			if e == "security" {
				t.ScopeSecurity = true
			}
		}
	}
}

// ---- the device page's Updates tab

// otherCategories joins the category names of a Windows update (products, such as "Windows 11") without the
// classification's own name; "" when nothing is left.
func otherCategories(cats []string, classLabel string) string {
	var out []string
	for _, c := range cats {
		if c != classLabel {
			out = append(out, c)
		}
	}
	return strings.Join(out, ", ")
}

type missingRow struct {
	Title, KB, Categories, Class, Size, Restart string
	SevKey                                      string
	Name, From, To, Security                    string
}

type kbRow struct {
	KB, By, ByHref, Label string
	When, RemovedAt       int64
}

type changeRow struct {
	At   int64
	Text string
}

type chartSeg struct {
	Class string
	Y, H  int
}

type chartBar struct {
	X, W        int
	Segs        []chartSeg
	LX, LY      int
	Value       string
	Tip         string
	Axis        string
	AxisX       int
	HasBar, Lbl bool
}

type chartView struct {
	W, H, PlotH, Base, LabelY int
	Bars                      []chartBar
	Title, Desc               string
	Caption                   string
	AllEmpty                  bool
}

type devUpdates struct {
	patchstate.DeviceRow
	Why                    []string
	OSText, OSSub          string
	CountsText             string
	RestartText, RestartSb string
	Source, Endpoint       string
	ScanAgo                string
	ScanJob, ScanJobTitle  string
	InvAgo                 string
	AgeDays                string
	IsWin                  bool
	Missing, MissingMore   missTable
	Notes                  []string
	KBs, KBsMore           []kbRow
	KBTotal                int
	History                []changeRow
	Repos                  []repoRow
	Chart                  chartView
}

// missTable is one table of missing updates; the first missShown rows are on the page, the rest fold away.
type missTable struct {
	IsWin bool
	Rows  []missingRow
}

const missShown = 25

type repoRow struct {
	ID, Manager, URL, Class, Signed, Age, Flags string
}

func humanSize(b int64) string {
	switch {
	case b <= 0:
		return dash
	case b < 1<<20:
		return fmt.Sprintf("%d KB", (b+1023)>>10)
	case b < 1<<30:
		return fmt.Sprintf("%.1f MB", float64(b)/(1<<20))
	}
	return fmt.Sprintf("%.1f GB", float64(b)/(1<<30))
}

// countsText is the one-line summary of a device's scan: "3 missing · 0 critical security, 1 security, 2 non-security".
func countsText(sc *patchstate.Scan) string {
	if sc == nil {
		return dash
	}
	plus := ""
	if !sc.Exact {
		plus = "+"
	}
	parts := []string{}
	if sc.Critical != nil {
		parts = append(parts, fmt.Sprintf("%d%s %s", *sc.Critical, plus, patchstate.GroupCritical))
	}
	switch {
	case sc.Security != nil:
		parts = append(parts, fmt.Sprintf("%d%s security", *sc.Security, plus))
	case sc.SecurityKnown != nil && !*sc.SecurityKnown:
		parts = append(parts, "security unknown")
	}
	parts = append(parts, fmt.Sprintf("%d%s %s", sc.Other, plus, patchstate.GroupOther))
	return fmt.Sprintf("%d%s missing · %s", sc.Total, plus, strings.Join(parts, ", "))
}

func changeText(c patchstate.OSChange) string {
	var parts []string
	for _, x := range []struct{ what, from, to string }{{"Version", c.OldVersion, c.NewVersion}, {"Build", c.OldBuild, c.NewBuild},
		{"Kernel", c.OldKernel, c.NewKernel}} {
		if x.from != x.to {
			f := x.from
			if f == "" {
				f = dash
			}
			parts = append(parts, x.what+" "+f+" → "+x.to)
		}
	}
	return strings.Join(parts, "; ")
}

// kbShown is how many installed updates the table lists before the rest folds away.
const kbShown = 15

func (s *Server) devUpdates(ctx context.Context, d *patchstate.DeviceDetail, family string) *devUpdates {
	now := s.now().Unix()
	u := &devUpdates{DeviceRow: d.DeviceRow, IsWin: family == "windows", AgeDays: daysText(d.MaxAgeS)}
	u.Why = whyLines(&d.DeviceRow, now)
	u.OSText, u.OSSub = osLines(&d.DeviceRow)
	u.CountsText = countsText(d.Scan)
	u.Source = sourceText(d.Scan)
	switch {
	case !d.RebootKnown:
		u.RestartText = "Not known"
	case d.RebootPending:
		u.RestartText, u.RestartSb = "Pending", strings.Join(d.RebootSources, ", ")
	default:
		u.RestartText = "No"
	}
	if d.InventoryAt > 0 {
		u.InvAgo = ago(now, d.InventoryAt)
	}
	n := s.names(ctx)
	jobTitle := func(id string) string {
		t, _ := n.ref(id)
		return strings.TrimPrefix(t, "job: ")
	}
	if sc := d.Scan; sc != nil {
		u.Endpoint, u.ScanAgo = sc.Endpoint, ago(now, sc.ScannedAt)
		u.ScanJob, u.ScanJobTitle = sc.JobID, jobTitle(sc.JobID)
		switch {
		case d.Status == patchstate.StatusScanTooOld:
			u.Notes = append(u.Notes, "This scan is older than "+u.AgeDays+" days, so its numbers are no longer trusted. Scan again.")
		case sc.ChangedSince > 0:
			u.Notes = append(u.Notes, "An install finished after this scan, so the list may be out of date. Scan again.")
		}
		if sc.Truncated {
			if sc.Exact {
				u.Notes = append(u.Notes, fmt.Sprintf("Only the first %d of %d updates are listed by name; the counts cover all of them.", sc.Listed, sc.Total))
			} else {
				u.Notes = append(u.Notes, fmt.Sprintf("Only the first %d updates are listed and this scan didn't say how many more there are, so the counts are lower bounds.", sc.Listed))
			}
		}
	}
	if d.LastFailure != nil && (d.Scan == nil || d.LastFailure.At > d.Scan.ScannedAt) {
		u.Notes = append(u.Notes, "The latest scan attempt failed: "+reasonText(d.LastFailure.Reason)+".")
	}
	u.Missing.IsWin, u.MissingMore.IsWin = u.IsWin, u.IsWin
	for i, m := range d.Missing {
		r := missingRow{Title: m.Title, KB: m.KB, Size: humanSize(m.Size), Name: m.Name, From: m.From, To: m.To}
		if m.Kind == patchstate.KindPkg {
			r.Security = "Not known"
			if m.Security != nil {
				r.Security = map[bool]string{true: "Yes", false: "No"}[*m.Security]
			}
		} else {
			r.SevKey = "unrated"
			if m.Severity != "" {
				r.SevKey = strings.ToLower(m.Severity)
			}
			r.Restart = map[string]string{"always": "Yes", "may": "Maybe", "never": "No"}[m.Reboot]
			if r.Restart == "" {
				r.Restart = dash
			}
			if r.KB == "" {
				r.KB = dash
			}
			r.Class = patchstate.ClassificationLabel(m.Class)
			if r.Class == "" {
				r.Class = dash
			}
			r.Categories = otherCategories(m.Categories, r.Class)
		}
		if i < missShown {
			u.Missing.Rows = append(u.Missing.Rows, r)
		} else {
			u.MissingMore.Rows = append(u.MissingMore.Rows, r)
		}
	}
	for i, k := range d.KBs {
		r := kbRow{KB: k.KB, When: k.FirstSeen, Label: "first seen", RemovedAt: k.RemovedAt}
		switch {
		case k.InstalledJob != "":
			r.By, r.ByHref = "Job: "+jobTitle(k.InstalledJob), "/jobs/"+k.InstalledJob
			if k.InstalledAt > 0 {
				r.When, r.Label = k.InstalledAt, "installed"
			}
		case k.Baseline:
			r.By = "Present at the first inventory"
		default:
			r.By = "Not through a job ManageMyPrem knows of"
		}
		if i < kbShown {
			u.KBs = append(u.KBs, r)
		} else {
			u.KBsMore = append(u.KBsMore, r)
		}
	}
	u.KBTotal = len(d.KBs)
	for _, c := range d.History {
		u.History = append(u.History, changeRow{At: c.At, Text: changeText(c)})
	}
	for _, r := range d.Repos {
		rr := repoRow{ID: r.ID, Manager: r.Manager, URL: r.URL, Class: r.Class, Signed: map[bool]string{true: "Yes", false: "No"}[r.SignedMetadata],
			Age: dash, Flags: strings.Join(r.Flags, ", ")}
		if r.AgeS > 0 {
			rr.Age = humanDuration(r.AgeS)
		}
		u.Repos = append(u.Repos, rr)
	}
	u.Chart = buildChart(d.Days, s.now())
	return u
}

// buildChart draws the missing updates per day of the last 14 days (UTC) as stacked bars: critical security, security and
// non-security. A day without a scan has no bar. Sizes are attributes of the SVG elements, the colours classes of the
// stylesheet; the text alternative is the SVG's title and description.
func buildChart(days []patchstate.Day, now time.Time) chartView {
	const slot, plotH, top, left = 28, 120, 20, 14
	c := chartView{W: slot*14 + left*2, H: top + plotH + 28, LabelY: top + plotH + 16, PlotH: plotH, Base: top + plotH, AllEmpty: true}
	byDay := map[string]patchstate.Day{}
	maxTotal := int64(1)
	for _, d := range days {
		byDay[d.Day] = d
		if d.Total > maxTotal {
			maxTotal = d.Total
		}
		c.AllEmpty = false
	}
	today := now.UTC().Truncate(24 * time.Hour)
	var desc []string
	for i := 0; i < 14; i++ {
		t := today.AddDate(0, 0, i-13)
		key := t.Format(time.DateOnly)
		b := chartBar{X: left + i*slot + 4, W: slot - 8, AxisX: left + i*slot + slot/2}
		if (13-i)%2 == 0 {
			b.Lbl, b.Axis = true, t.Format("2 Jan")
			if i == 13 {
				b.Axis = "Today"
			}
		}
		if d, ok := byDay[key]; ok {
			plus := ""
			if !d.Exact {
				plus = "+"
			}
			h := func(v int64) int { return int(v * plotH / maxTotal) }
			var crit, sec int64
			if d.Critical != nil {
				crit = *d.Critical
			}
			if d.Security != nil {
				sec = *d.Security
			}
			other := d.Other
			y := c.Base
			for _, sg := range []struct {
				class string
				n     int64
			}{{"seg-other", other}, {"seg-sec", sec}, {"seg-crit", crit}} {
				if sg.n > 0 {
					hh := h(sg.n)
					if hh < 1 {
						hh = 1
					}
					y -= hh
					b.Segs = append(b.Segs, chartSeg{Class: sg.class, Y: y, H: hh})
				}
			}
			b.HasBar, b.Value = true, strconv.FormatInt(d.Total, 10)+plus
			b.LX, b.LY = b.AxisX, y-4
			if len(b.Segs) == 0 { // nothing missing: a thin mark on the axis, and the 0 above it
				b.LY = c.Base - 4
			}
			tip := fmt.Sprintf("%s: %s missing", t.Format("2 Jan"), b.Value)
			switch {
			case d.Critical != nil && d.Security != nil:
				tip += fmt.Sprintf(" (%d critical security, %d security, %d non-security)", crit, sec, other)
			case d.Security != nil:
				tip += fmt.Sprintf(" (%d security, %d non-security)", sec, other)
			}
			b.Tip = tip
			desc = append(desc, tip)
		}
		c.Bars = append(c.Bars, b)
	}
	c.Title = "Missing updates per day, last 14 days"
	if len(desc) == 0 {
		c.Desc = "No scan was received in the last 14 days."
	} else {
		c.Desc = "Bar chart, one bar per day with a scan (days are UTC). " + strings.Join(desc, "; ") + "."
	}
	return c
}

// ---- the option "a scan is too old after N days"

// optionScanAge sets patchstate's scan_max_age_s from a number of days (manage-devices; audited by patchstate).
func (s *Server) optionScanAge(w http.ResponseWriter, r *http.Request) {
	raw := strings.TrimSpace(r.PostFormValue("days"))
	days, err := strconv.ParseFloat(raw, 64)
	if err != nil || days < 1 || days > 365 {
		s.fail(w, r, http.StatusBadRequest, errors.New("enter the number of days as a number from 1 to 365"))
		return
	}
	secs := int64(days*86400 + 0.5)
	if err := patchstate.SetOption(r.Context(), s.DB, actor(r), secs); err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, patchstate.ErrOptionRange) {
			code = http.StatusBadRequest
		}
		s.fail(w, r, code, err)
		return
	}
	done(w, r, "/groups", "A scan is now too old after "+daysText(secs)+" days")
}

// optionSoftwareRetention sets software's software_retention_s from a number of days (manage-devices; audited by
// software).
func (s *Server) optionSoftwareRetention(w http.ResponseWriter, r *http.Request) {
	raw := strings.TrimSpace(r.PostFormValue("days"))
	days, err := strconv.ParseFloat(raw, 64)
	if err != nil || days < software.MinRetention/86400 || days > software.MaxRetention/86400 {
		s.fail(w, r, http.StatusBadRequest, errors.New("enter the number of days as a number from 30 to 3650"))
		return
	}
	secs := int64(days*86400 + 0.5)
	if err := software.SetRetention(r.Context(), s.DB, actor(r), secs); err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, software.ErrRetentionRange) {
			code = http.StatusBadRequest
		}
		s.fail(w, r, code, err)
		return
	}
	done(w, r, "/groups", "Installed-software history is now kept for "+daysText(secs)+" days")
}

// optionPatchRetention sets patchstate's patch_retention_s from a number of days (manage-devices; audited by
// patchstate).
func (s *Server) optionPatchRetention(w http.ResponseWriter, r *http.Request) {
	raw := strings.TrimSpace(r.PostFormValue("days"))
	days, err := strconv.ParseFloat(raw, 64)
	if err != nil || days < patchstate.MinRetention/86400 || days > patchstate.MaxRetention/86400 {
		s.fail(w, r, http.StatusBadRequest, errors.New("enter the number of days as a number from 30 to 3650"))
		return
	}
	secs := int64(days*86400 + 0.5)
	if err := patchstate.SetRetention(r.Context(), s.DB, actor(r), secs); err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, patchstate.ErrRetentionRange) {
			code = http.StatusBadRequest
		}
		s.fail(w, r, code, err)
		return
	}
	done(w, r, "/groups", "Patch-status history is now kept for "+daysText(secs)+" days")
}

// ---- scan after install

// optionScanAfterInstall turns patchstate's scan_after_install on (on=1) or off (the box unticked: no on value)
// (manage-devices; audited by patchstate).
func (s *Server) optionScanAfterInstall(w http.ResponseWriter, r *http.Request) {
	on := r.PostFormValue("on") == "1"
	if err := patchstate.SetScanAfterInstall(r.Context(), s.DB, actor(r), on); err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	msg := "The server now scans a device after an update install"
	if !on {
		msg = "The server no longer scans a device after an update install"
	}
	done(w, r, "/groups", msg)
}

// followLine is the job page's line about the scan the server wanted after the job.
type followLine struct{ Text, Link, Href string }

// followUpLine says which scan followed a job (linked by name), that one will, or why none was created; nil when
// the job wanted no scan.
func (s *Server) followUpLine(ctx context.Context, n *names, jobID string) *followLine {
	f, err := patchstate.FollowUpOf(ctx, s.DB, jobID)
	if err != nil || f == nil {
		return nil
	}
	l := &followLine{}
	if f.ScanJob != "" {
		if l.Link = n.jobTitle(f.ScanJob); l.Link != "" {
			l.Href = "/jobs/" + f.ScanJob
		}
	}
	switch f.State {
	case patchstate.FollowOpen:
		l.Text = "A scan of the device will follow: the server creates it shortly."
	case patchstate.FollowCreated:
		l.Text = "Followed by the scan:"
	default:
		l.Text = "No scan was created after this job: " + f.Note
		if l.Href != "" {
			l.Text += ":"
		} else {
			l.Text += "."
		}
	}
	if l.Href == "" && f.State == patchstate.FollowCreated {
		l.Text = "Followed by a scan the database no longer has."
	}
	return l
}
