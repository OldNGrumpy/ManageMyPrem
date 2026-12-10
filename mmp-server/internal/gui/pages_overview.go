// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"mmp/server/internal/patchstate"
)

// The patch status part of the Overview: tiles by status, the last 14 days, the devices that need attention and the
// most widespread missing updates. It reads the fleet once (patchstate.Fleet), the 14 days once and the missing
// updates once, whatever the number of devices; the same rules as the Updates page decide what counts.

const (
	attentionRows  = 8
	widespreadRows = 5
)

type tileView struct {
	Key, N, Label, Sub, Href string
}

type attentionRow struct {
	DeviceID, Host, OSText, Status, Counts string
	ScanAt                                 int64
	Why                                    []string
}

type widespreadRow struct {
	updateView
	Href string
}

type overviewPatch struct {
	Devices       int
	Tiles         []tileView
	NeverScanned  int
	Attention     []attentionRow
	AttentionMore int
	HasChart      bool
	Chart         chartView
	Widespread    []widespreadRow
	TooOldDevices int
	AgeDays       string
	Unavailable   bool
}

// updatesHref links to the Updates page, by device with a filter or by update with a text filter.
func updatesHref(view, filter, q string) string { return chipHref(view, filter, q, "") }

func (s *Server) overviewPatch(ctx context.Context) *overviewPatch {
	now := s.now()
	o := &overviewPatch{}
	fleet, err := patchstate.Fleet(ctx, s.DB, now)
	if err != nil {
		s.Log.Printf("gui: overview patch status: %v", err)
		o.Unavailable = true
		return o
	}
	o.Devices = len(fleet)
	if len(fleet) == 0 {
		return o
	}
	sum, err := patchstate.SummaryOf(ctx, s.DB, now, fleet)
	if err != nil {
		s.Log.Printf("gui: overview patch status: %v", err)
		o.Unavailable = true
		return o
	}
	ups, err := patchstate.ByUpdate(ctx, s.DB)
	if err != nil {
		s.Log.Printf("gui: overview patch status: %v", err)
		o.Unavailable = true
		return o
	}
	maxAge, _ := patchstate.Option(ctx, s.DB)
	o.AgeDays = daysText(maxAge)

	tot := patchstate.TotalsOf(fleet)
	by := sum.ByStatus
	secure, critical, restart := tot.MissingSec, tot.MissingCrit, tot.Restart
	o.NeverScanned = tot.NeverScanned
	o.TooOldDevices = tot.ScanTooOld
	n := strconv.Itoa
	o.Tiles = []tileView{
		{patchstate.StatusUpToDate, fmt.Sprintf("%d of %d", by[patchstate.StatusUpToDate], len(fleet)), "Fully patched", "Nothing missing, scan is fresh", updatesHref("device", "uptodate", "")},
		{patchstate.StatusMissingSecurity, n(secure), "Missing security updates", fmt.Sprintf("%d of them missing %s", critical, patchstate.GroupCritical), updatesHref("device", "security", "")},
		{patchstate.StatusRestartPending, n(restart), "Restart pending", "Waiting for a restart, whatever else is missing", updatesHref("device", "restart", "")},
		{patchstate.StatusScanTooOld, n(by[patchstate.StatusScanTooOld]), "Scan too old", "No scan for more than " + o.AgeDays + " days (configurable)", updatesHref("device", "old", "")},
		{patchstate.StatusUnknown, n(by[patchstate.StatusUnknown]), "Security status unknown", "The repositories don't mark security updates", updatesHref("device", "unknown", "")},
	}

	// Needs attention: every device that isn't up to date, the worst status first (patchstate.NeedsAttention).
	attn := patchstate.NeedsAttention(fleet)
	if len(attn) > attentionRows {
		o.AttentionMore, attn = len(attn)-attentionRows, attn[:attentionRows]
	}
	for i := range attn {
		d := &attn[i]
		r := attentionRow{DeviceID: d.DeviceID, Host: d.Hostname, Status: d.Status}
		r.OSText, _ = osLines(d)
		if r.Host == "" {
			r.Host = d.DeviceID
		}
		if d.Scan != nil {
			r.Counts, r.ScanAt = countsText(d.Scan), d.Scan.ScannedAt
		}
		switch d.Status {
		case patchstate.StatusNeverScanned, patchstate.StatusRestartPending, patchstate.StatusUnknown:
			r.Why = whyLines(d, now.Unix())
		}
		o.Attention = append(o.Attention, r)
	}

	// The 14 days; nothing to draw before the first scan.
	for _, d := range sum.Days {
		o.HasChart = o.HasChart || d.Scanned > 0
	}
	if o.HasChart {
		o.Chart = buildFleetChart(sum.Days)
	}

	// Most widespread: security updates by the number of devices missing them; a scan that is too old isn't trusted
	// (patchstate.Widespread).
	var rows []widespreadRow
	for _, u := range patchstate.Widespread(ups, fleet) {
		uv, _ := viewOfUpdate(u, true, 3)
		key := u.KB
		switch {
		case u.Kind == patchstate.KindPkg:
			key = u.Name
		case key == "":
			key = u.Title
		}
		rows = append(rows, widespreadRow{uv, updatesHref("update", "", key)})
	}
	if len(rows) > widespreadRows {
		rows = rows[:widespreadRows]
	}
	o.Widespread = rows
	return o
}

func critCount(s *patchstate.Scan) int64 { return patchstate.CriticalCount(s) }

// buildFleetChart draws devices missing security updates for each of the last 14 days (UTC, as the data is): the
// bar is split into devices missing critical security updates and devices missing only security updates. A day without a
// known scan has no bar. Like the device page's chart, sizes are SVG attributes and colours classes of the stylesheet.
func buildFleetChart(days []patchstate.FleetDay) chartView {
	const slot, plotH, top, left = 40, 120, 20, 14
	n := len(days)
	c := chartView{W: slot*n + left*2, H: top + plotH + 28, LabelY: top + plotH + 16, PlotH: plotH, Base: top + plotH}
	maxV := 1
	for _, d := range days {
		if d.MissingSecurity > maxV {
			maxV = d.MissingSecurity
		}
	}
	var desc []string
	for i, d := range days {
		t, _ := time.Parse(time.DateOnly, d.Day)
		b := chartBar{X: left + i*slot + 8, W: slot - 16, AxisX: left + i*slot + slot/2}
		if (n-1-i)%2 == 0 {
			b.Lbl, b.Axis = true, t.Format("2 Jan")
			if i == n-1 {
				b.Axis = "Today"
			}
		}
		if d.Scanned > 0 {
			y := c.Base
			for _, sg := range []struct {
				class string
				v     int
			}{{"seg-sec", d.MissingSecurity - d.MissingCritical}, {"seg-crit", d.MissingCritical}} {
				if sg.v > 0 {
					h := sg.v * plotH / maxV
					if h < 1 {
						h = 1
					}
					y -= h
					b.Segs = append(b.Segs, chartSeg{Class: sg.class, Y: y, H: h})
				}
			}
			b.HasBar, b.Value = true, strconv.Itoa(d.MissingSecurity)
			b.LX, b.LY = b.AxisX, y-4
			if len(b.Segs) == 0 {
				b.LY = c.Base - 4
			}
			b.Tip = fmt.Sprintf("%s: %d of %d scanned devices missing security updates (%d of them %s)", t.Format("2 Jan"), d.MissingSecurity, d.Scanned, d.MissingCritical, patchstate.GroupCritical)
			desc = append(desc, b.Tip)
		}
		c.Bars = append(c.Bars, b)
	}
	c.Title = "Devices missing security updates, last 14 days"
	c.Desc = "Bar chart, one bar per day with a known scan: " + strings.Join(desc, "; ")
	return c
}
