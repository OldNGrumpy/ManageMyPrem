// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"mmp/server/internal/notify"
	"mmp/server/internal/patchstate"
	"mmp/server/internal/software"
)

// The patch report (docs/patch-status.md "Reports"): one printable page with what the patch summary mail says (the rules
// are patchstate's TotalsOf, NeedsAttention and Widespread, and notify.AlertSummary, the same as the mail and the
// Overview), the trend of the period as charts and the full device table. It is a page, not a file: "Print" opens the
// browser's print dialog, the stylesheet's @media print rules lay it out, and the browser's "save as PDF" makes the file.
// Times in the header and the tables are written by the server (the server's time zone and UTC), not by mmp.js, so a
// printed copy doesn't depend on the reader's browser.

// Periods the page offers, in days, and how much of each list the report prints.
var reportPeriods = []int{7, 30, 90}

const (
	reportAttentionRows  = 20 // as the mail
	reportWidespreadRows = 10 // as the mail
	reportSoftwareRows   = 100
)

type reportLegend struct{ Class, Label string }

type reportBar struct {
	X, W        int
	Segs        []chartSeg
	LX, LY      int
	Value       string
	Tip         string
	HasBar, Lbl bool
	Axis        string
	AxisX       int
}

// trendDay is one day of a trend chart: Parts are the stacked values from the bottom, matching the legend.
type trendDay struct {
	Day   string // YYYY-MM-DD (UTC)
	Has   bool   // a bar is drawn
	Parts []int
	Cells []string // the data table's cells after the day
	Tip   string
}

type trendRow struct {
	Day   string
	Cells []string
}

// trendChart is a bar chart of days, drawn as an inline SVG like the Overview's chart (sizes are attributes, colours are
// classes of the stylesheet), with its text alternative (title, description) and the data as a table for a reader who
// can't see the picture.
type trendChart struct {
	ID, Title, Desc, Empty string
	W, H, Base, LabelY     int
	Bars                   []reportBar
	Legend                 []reportLegend
	Cols                   []string
	Rows                   []trendRow
	Peak                   string
	HasBars                bool
}

// buildTrend draws days (oldest first); a day with Has set gets a bar. empty is said instead of the chart when no day has one.
func buildTrend(id, title, empty string, legend []reportLegend, cols []string, days []trendDay) trendChart {
	n := len(days)
	c := trendChart{ID: id, Title: title, Empty: empty, Legend: legend, Cols: cols}
	if n == 0 {
		return c
	}
	const plotH, top, left = 120, 22, 14
	slot := max(10, min(40, 900/n))
	gap := max(1, slot/8)
	step := max(1, (54+slot-1)/slot)
	c.W, c.H, c.Base, c.LabelY = slot*n+left*2, top+plotH+28, top+plotH, top+plotH+16
	maxV, peakDay := 1, ""
	for _, d := range days {
		sum := 0
		for _, p := range d.Parts {
			sum += p
		}
		if d.Has && sum > maxV {
			maxV, peakDay = sum, d.Day
		}
	}
	for i, d := range days {
		b := reportBar{X: left + i*slot + gap, W: slot - 2*gap, AxisX: left + i*slot + slot/2}
		if (n-1-i)%step == 0 {
			t, _ := time.Parse(time.DateOnly, d.Day)
			b.Lbl, b.Axis = true, t.Format("2 Jan")
		}
		if d.Has {
			y, sum := c.Base, 0
			for k, v := range d.Parts {
				sum += v
				if v > 0 && k < len(legend) {
					h := max(1, v*plotH/maxV)
					y -= h
					b.Segs = append(b.Segs, chartSeg{Class: legend[k].Class, Y: y, H: h})
				}
			}
			b.HasBar, b.Value, b.Tip = true, strconv.Itoa(sum), d.Tip
			b.LX, b.LY = b.AxisX, y-4
			if len(b.Segs) == 0 {
				b.LY = c.Base - 4
			}
			if slot < 24 {
				b.Value = "" // too narrow for numbers: the bar's title and the table have them
			}
			c.HasBars = true
		}
		c.Bars = append(c.Bars, b)
		c.Rows = append(c.Rows, trendRow{Day: d.Day, Cells: d.Cells})
	}
	if c.HasBars {
		c.Peak = fmt.Sprintf("Highest: %d", maxV)
		c.Desc = fmt.Sprintf("Bar chart, one bar per day from %s to %s (UTC days). The highest bar is %d on %s. The same numbers are in the table under the chart.",
			days[0].Day, days[n-1].Day, maxV, peakDay)
	}
	return c
}

type reportTile struct{ Label, Value, Sub string }

type reportDevice struct {
	ID, Host, OSText, Status, Crit, Sec, Other, Restart, LastScan string
	Why                                                           []string
}

type reportWide struct {
	Devices, Title, Sub, SevKey string
}

type reportChange struct{ Seen, Host, Name, Verb, Version string }

type reportPage struct {
	Days         int
	Periods      []chipLink
	Note         string
	ServerName   string
	URL          string
	Generated    string // in the server's time zone
	GeneratedUTC string
	Zone         string
	Since, Until string // the period, in the server's time zone

	Devices     int
	Tiles       []reportTile
	HasChange   bool
	ChangeThen  string
	ChangeLines []string
	Charts      []trendChart

	Attention      []reportDevice
	AttentionN     int
	AttentionMore  int
	Widespread     []reportWide
	WidespreadMore int
	OpenAlerts     string
	AlertsOpenN    int
	Raised         int

	SWCounts   string
	SWTotal    int
	SWRows     []reportChange
	SWMore     int
	SWNote     string
	All        []reportDevice
	AgeDays    string
	CSVDevices string
	CSVUpdates string
	CSVSoft    string
	CSVChanges string
}

func reportDeviceOf(d patchstate.DeviceRow, now time.Time) reportDevice {
	fr := fleetRowOf(d, now)
	r := reportDevice{ID: d.DeviceID, Host: hostOrID(d.Hostname, d.DeviceID), OSText: fr.OSText, Status: d.Status, Crit: fr.Crit, Sec: fr.Sec, Other: fr.Other,
		Restart: fr.Restart, LastScan: "never", Why: fr.Why}
	if d.Scan != nil {
		r.LastScan = time.Unix(d.Scan.ScannedAt, 0).UTC().Format("2006-01-02 15:04")
	}
	return r
}

// reportDays decides the period: the asked number of days when the page offers it, 7 when the value is no period, the longest
// offered period when the patch-status retention is shorter than the asked one. note says so.
func reportDays(asked string, retention int64) (days int, offered []int, note string) {
	retDays := int(retention / 86400)
	for _, p := range reportPeriods {
		if p <= retDays {
			offered = append(offered, p)
		}
	}
	days = 7
	if n, err := strconv.Atoi(asked); err == nil {
		for _, p := range reportPeriods {
			if p == n {
				days = n
			}
		}
	}
	if days > retDays {
		days = offered[len(offered)-1]
		note = fmt.Sprintf("The patch-status history is kept for %d days (Groups and settings), so the longest period is %d days.", retDays, days)
	}
	return days, offered, note
}

func (s *Server) patchReport(w http.ResponseWriter, r *http.Request) {
	p, err := s.reportData(r)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	s.render(w, r, "report", "Patch report", "reports", p)
}

func (s *Server) reportData(r *http.Request) (*reportPage, error) {
	ctx, now := r.Context(), s.now()
	loc := s.location()
	ret, err := patchstate.Retention(ctx, s.DB)
	if err != nil {
		return nil, err
	}
	days, offered, note := reportDays(r.URL.Query().Get("days"), ret)
	p := &reportPage{Days: days, Note: note, Zone: s.zone()}
	for _, d := range offered {
		p.Periods = append(p.Periods, chipLink{Label: fmt.Sprintf("Last %d days", d), Href: "/reports/patch?days=" + strconv.Itoa(d), On: d == days})
	}
	if len(offered) < len(reportPeriods) && note == "" {
		p.Note = fmt.Sprintf("Longer periods need a longer patch-status history: it is kept for %d days now (Groups and settings).", ret/86400)
	}
	p.URL = s.guiURL(r)
	if u, err := url.Parse(p.URL); err == nil && u.Host != "" {
		p.ServerName = u.Host
	} else {
		p.ServerName = p.URL
	}
	p.Generated = now.In(loc).Format("2006-01-02 15:04 MST")
	p.GeneratedUTC = now.UTC().Format("2006-01-02 15:04")
	start := now.UTC().Truncate(24*time.Hour).AddDate(0, 0, -days)
	p.Since, p.Until = start.In(loc).Format("2006-01-02 15:04 MST"), now.In(loc).Format("2006-01-02 15:04 MST")

	fleet, err := patchstate.Fleet(ctx, s.DB, now)
	if err != nil {
		return nil, err
	}
	maxAge, err := patchstate.Option(ctx, s.DB)
	if err != nil {
		return nil, err
	}
	p.AgeDays = daysText(maxAge)
	tot := patchstate.TotalsOf(fleet)
	p.Devices = tot.Devices
	if tot.Devices > 0 {
		crit := ""
		if tot.MissingSec > 0 {
			crit = fmt.Sprintf("%d of them missing %s", tot.MissingCrit, patchstate.GroupCritical)
		}
		p.Tiles = []reportTile{
			{"Fully patched", fmt.Sprintf("%d of %d", tot.UpToDate, tot.Devices), ""},
			{"Missing security updates", strconv.Itoa(tot.MissingSec), crit},
			{"Restart pending", strconv.Itoa(tot.Restart), ""},
			{"Scan too old", strconv.Itoa(tot.ScanTooOld), "over " + p.AgeDays + " days"},
			{"Security status unknown", strconv.Itoa(tot.Unknown), ""},
			{"Never scanned", strconv.Itoa(tot.NeverScanned), ""},
		}
	}

	// The days of the period and the devices missing updates on each.
	var fleetDays []patchstate.FleetDay
	if tot.Devices > 0 {
		sum, err := patchstate.SummaryOfDays(ctx, s.DB, now, fleet, days+1)
		if err != nil {
			return nil, err
		}
		fleetDays = sum.Days
	}
	if n := len(fleetDays); n > 1 {
		then, cur := fleetDays[0], fleetDays[n-1]
		if then.Scanned > 0 && cur.Scanned > 0 {
			p.HasChange = true
			p.ChangeThen = then.Day
			p.ChangeLines = []string{
				fmt.Sprintf("Devices missing security updates: %d then, %d now (%s).", then.MissingSecurity, cur.MissingSecurity, changeWord(cur.MissingSecurity-then.MissingSecurity)),
				fmt.Sprintf("Of those, missing %s: %d then, %d now (%s).", patchstate.GroupCritical, then.MissingCritical, cur.MissingCritical, changeWord(cur.MissingCritical-then.MissingCritical)),
				fmt.Sprintf("Devices with a scan not older than %s days are counted, as the Overview chart counts them.", p.AgeDays),
			}
		}
	}

	// Software changes per UTC day: from the first day of the chart.
	sinceT := start
	if len(fleetDays) == 0 {
		sinceT = now.UTC().Truncate(24*time.Hour).AddDate(0, 0, -days)
	}
	dayCounts, err := software.DayCounts(ctx, s.DB, sinceT.Unix())
	if err != nil {
		return nil, err
	}
	swByDay := map[string]software.DayCount{}
	for _, d := range dayCounts {
		swByDay[d.Day] = d
		p.SWTotal += d.Total
	}
	if swRet, err := software.Retention(ctx, s.DB); err == nil && int(swRet/86400) < days {
		p.SWNote = fmt.Sprintf("The installed-software history is kept for %d days, so the days before that show no changes.", swRet/86400)
	}

	p.Charts = s.reportCharts(days, now, fleetDays, swByDay)

	// Needs attention, widespread updates (the mail's rules and limits), alerts.
	attn := patchstate.NeedsAttention(fleet)
	p.AttentionN = len(attn)
	for i, d := range attn {
		if i == reportAttentionRows {
			p.AttentionMore = len(attn) - reportAttentionRows
			break
		}
		p.Attention = append(p.Attention, reportDeviceOf(d, now))
	}
	if tot.Devices > 0 {
		ups, err := patchstate.ByUpdate(ctx, s.DB)
		if err != nil {
			return nil, err
		}
		wide := patchstate.Widespread(ups, fleet)
		for i, u := range wide {
			if i == reportWidespreadRows {
				p.WidespreadMore = len(wide) - reportWidespreadRows
				break
			}
			uv, _ := viewOfUpdate(u, true, 0)
			p.Widespread = append(p.Widespread, reportWide{Devices: fmt.Sprintf("%d of %d", len(u.Devices), tot.Devices), Title: uv.Title, Sub: uv.Sub, SevKey: uv.SevKey})
		}
	}
	open, raised, err := notify.AlertSummary(ctx, s.DB, start)
	if err != nil {
		return nil, err
	}
	var parts []string
	for _, a := range open {
		p.AlertsOpenN += a.N
		parts = append(parts, fmt.Sprintf("%d %s", a.N, a.Severity))
	}
	p.OpenAlerts, p.Raised = strings.Join(parts, ", "), raised

	// Software changes: the counts of the period and the newest rows.
	var tot2 software.DayCount
	for _, d := range dayCounts {
		tot2.Installed += d.Installed
		tot2.Upgraded += d.Upgraded
		tot2.Downgraded += d.Downgraded
		tot2.Changed += d.Changed
		tot2.Removed += d.Removed
	}
	var sp []string
	for _, k := range []struct {
		n    int
		what string
	}{{tot2.Installed, software.ChangeInstalled}, {tot2.Upgraded, software.ChangeUpgraded}, {tot2.Downgraded, software.ChangeDowngraded},
		{tot2.Changed, software.ChangeChanged}, {tot2.Removed, software.ChangeRemoved}} {
		if k.n > 0 {
			sp = append(sp, fmt.Sprintf("%d %s", k.n, k.what))
		}
	}
	p.SWCounts = strings.Join(sp, ", ")
	if p.SWTotal > 0 {
		cs, err := software.Recent(ctx, s.DB, sinceT.Unix(), reportSoftwareRows)
		if err != nil {
			return nil, err
		}
		for _, c := range cs {
			v := versionText(c.To)
			switch c.Change {
			case software.ChangeRemoved:
				v = versionText(c.From)
			case software.ChangeInstalled:
			default:
				v = versionText(c.From) + " → " + versionText(c.To)
			}
			p.SWRows = append(p.SWRows, reportChange{Seen: time.Unix(c.SeenAt, 0).UTC().Format("2006-01-02 15:04"), Host: hostOrID(c.Hostname, c.DeviceID),
				Name: c.Name, Verb: c.Change, Version: v})
		}
		p.SWMore = p.SWTotal - len(p.SWRows)
	}

	// The full device table, the worst status first like the Updates page.
	all := append([]patchstate.DeviceRow(nil), fleet...)
	sort.SliceStable(all, func(i, j int) bool { return statusOrder[all[i].Status] < statusOrder[all[j].Status] })
	for _, d := range all {
		p.All = append(p.All, reportDeviceOf(d, now))
	}
	p.CSVDevices, p.CSVUpdates, p.CSVSoft = "/updates.csv", "/updates.csv?view=update", "/software.csv"
	p.CSVChanges = "/software/changes.csv?since=" + strconv.FormatInt(sinceT.Unix(), 10)
	return p, nil
}

// guiURL is the address people use for the GUI: the notification setting's GUI URL, else the first browser origin of the
// admin listener, else the address of this request.
func (s *Server) guiURL(r *http.Request) string {
	switch {
	case s.Notify != nil && s.Notify.GUIURL != "":
		return strings.TrimRight(s.Notify.GUIURL, "/")
	case len(s.Origins) > 0:
		return strings.TrimRight(s.Origins[0], "/")
	}
	return "https://" + r.Host
}

func changeWord(n int) string {
	switch {
	case n > 0:
		return fmt.Sprintf("+%d", n)
	case n < 0:
		return strconv.Itoa(n)
	}
	return "no change"
}

// reportCharts draws the three trends of the period: devices missing security updates, devices with none missing, and
// software changes. fleetDays has the period plus its first day (oldest first); software changes are counted for the same days.
func (s *Server) reportCharts(days int, now time.Time, fleetDays []patchstate.FleetDay, sw map[string]software.DayCount) []trendChart {
	span := fmt.Sprintf("last %d days", days)
	var miss, ok []trendDay
	for _, d := range fleetDays {
		t := d.Day
		m := trendDay{Day: t, Has: d.Scanned > 0, Parts: []int{d.MissingSecurity - d.MissingCritical, d.MissingCritical},
			Cells: []string{strconv.Itoa(d.Scanned), strconv.Itoa(d.MissingCritical), strconv.Itoa(d.MissingSecurity)},
			Tip:   fmt.Sprintf("%s: %d of %d scanned devices missing security updates (%d of them %s)", t, d.MissingSecurity, d.Scanned, d.MissingCritical, patchstate.GroupCritical)}
		miss = append(miss, m)
		ok = append(ok, trendDay{Day: t, Has: d.Scanned > 0, Parts: []int{d.Scanned - d.MissingSecurity},
			Cells: []string{strconv.Itoa(d.Scanned), strconv.Itoa(d.Scanned - d.MissingSecurity)},
			Tip:   fmt.Sprintf("%s: %d of %d scanned devices have no critical or security update missing", t, d.Scanned-d.MissingSecurity, d.Scanned)})
	}
	if len(fleetDays) == 0 { // no device: the period's days are still the table's rows
		for i := 0; i <= days; i++ {
			t := now.UTC().Truncate(24*time.Hour).AddDate(0, 0, i-days).Format(time.DateOnly)
			miss, ok = append(miss, trendDay{Day: t}), append(ok, trendDay{Day: t})
		}
	}
	var soft []trendDay
	for _, m := range miss {
		c := sw[m.Day]
		soft = append(soft, trendDay{Day: m.Day, Has: c.Total > 0, Parts: []int{c.Installed, c.Upgraded + c.Downgraded + c.Changed, c.Removed},
			Cells: []string{strconv.Itoa(c.Installed), strconv.Itoa(c.Upgraded + c.Downgraded + c.Changed), strconv.Itoa(c.Removed), strconv.Itoa(c.Total)},
			Tip: fmt.Sprintf("%s: %d software changes (%d installed, %d upgraded or changed, %d removed)", m.Day, c.Total, c.Installed,
				c.Upgraded+c.Downgraded+c.Changed, c.Removed)})
	}
	noScan := "No scan was known on any day of this period, so there is nothing to chart."
	return []trendChart{
		buildTrend("tc-missing", "Devices missing security updates, "+span, noScan,
			[]reportLegend{{"seg-sec", "Missing security only"}, {"seg-crit", "Missing critical security"}},
			[]string{"Devices scanned", "Missing critical security", "Missing security (critical included)"}, miss),
		buildTrend("tc-patched", "Devices with no missing security updates, "+span, noScan,
			[]reportLegend{{"seg-ok", "No critical or security update missing"}},
			[]string{"Devices scanned", "No critical or security update missing"}, ok),
		buildTrend("tc-software", "Software changes per day, "+span, "No software change was seen in this period.",
			[]reportLegend{{"seg-ins", "Installed"}, {"seg-upg", "Upgraded or changed"}, {"seg-rem", "Removed"}},
			[]string{"Installed", "Upgraded or changed", "Removed", "All changes"}, soft),
	}
}
