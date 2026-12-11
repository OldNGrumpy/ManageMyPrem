// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package notify

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"mmp/server/internal/audit"
	"mmp/server/internal/db"
	"mmp/server/internal/patchstate"
	"mmp/server/internal/software"
)

// The patch summary (docs/notifications.md "Patch summary"): one plain-text mail with the Overview's patch status, what
// changed since the previous period, the devices that need attention, the most widespread missing security updates, the
// alerts and the installed-software changes. The counting rules are patchstate's (TotalsOf, NeedsAttention, Widespread),
// the same as the Overview page. Host names, update titles and software names are device text: they appear in the body
// only, cleaned of control characters; the subject is made of numbers and a date.

// Limits of the lists in the mail; the rest is counted ("and N more").
const (
	summaryAttentionRows  = 20
	summaryWidespreadRows = 10
	summarySoftwareRows   = 20
)

// SummaryMail is a composed summary.
type SummaryMail struct {
	Subject, Body string
	Attention     int // devices that need attention
	Devices       int
}

// AlertCount is the number of open alerts of one severity.
type AlertCount struct {
	Severity string
	N        int
}

// AlertSummary counts the alerts that are open or acknowledged by severity, highest severity first (a severity MMP
// doesn't know counts as itself, after the known ones), and the alerts raised at or after since. The patch summary
// mail and the patch report page both use it, so they agree.
func AlertSummary(ctx context.Context, q db.Querier, since time.Time) (open []AlertCount, raised int, err error) {
	rows, err := q.QueryContext(ctx, `SELECT severity, COUNT(*) FROM alerts WHERE state <> 'resolved' GROUP BY severity`)
	if err != nil {
		return nil, 0, err
	}
	bySev := map[string]int{}
	for rows.Next() {
		var sev string
		var n int
		if err := rows.Scan(&sev, &n); err != nil {
			rows.Close()
			return nil, 0, err
		}
		bySev[sev] += n
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	for i := len(Severities) - 1; i >= 0; i-- {
		if n := bySev[Severities[i]]; n > 0 {
			open = append(open, AlertCount{Severities[i], n})
			delete(bySev, Severities[i])
		}
	}
	sevs := make([]string, 0, len(bySev))
	for sev := range bySev {
		sevs = append(sevs, sev)
	}
	sort.Strings(sevs)
	for _, sev := range sevs {
		open = append(open, AlertCount{sev, bySev[sev]})
	}
	if err := q.QueryRowContext(ctx, "SELECT COUNT(*) FROM alerts WHERE created_at >= ?", since).Scan(&raised); err != nil {
		return nil, 0, err
	}
	return open, raised, nil
}

// SummaryData is what a summary is made of, read at Now.
type SummaryData struct {
	Now, Since time.Time
	Zone       *time.Location // the date in the subject and the title
	MaxAgeDays string
	GUIURL     string
	Fleet      []patchstate.DeviceRow
	Totals     patchstate.Totals
	Attention  []patchstate.DeviceRow
	Widespread []patchstate.UpdateRow
	Then, Cur  *patchstate.FleetDay // missing security a period ago and today; nil without data
	OpenAlerts []AlertCount         // open or acknowledged, highest severity first
	Raised     int                  // alerts raised in the period
	Changes    []software.Change    // newest first, at most software.MaxLimit
}

// GatherSummary reads everything a summary shows (a fixed number of queries, whatever the fleet size).
func (s *Service) GatherSummary(ctx context.Context, sc Schedule) (*SummaryData, error) {
	now := s.now()
	d := &SummaryData{Now: now, Since: now.Add(-sc.Period()), Zone: sc.loc(), GUIURL: s.GUIURL}
	var err error
	if d.Fleet, err = patchstate.Fleet(ctx, s.DB, now); err != nil {
		return nil, err
	}
	d.Totals = patchstate.TotalsOf(d.Fleet)
	d.Attention = patchstate.NeedsAttention(d.Fleet)
	maxAge, err := patchstate.Option(ctx, s.DB)
	if err != nil {
		return nil, err
	}
	d.MaxAgeDays = fmt.Sprintf("%.4g", float64(maxAge)/86400)
	if len(d.Fleet) > 0 {
		sum, err := patchstate.SummaryOf(ctx, s.DB, now, d.Fleet)
		if err != nil {
			return nil, err
		}
		day := d.Since.Format(time.DateOnly)
		for i := range sum.Days {
			if sum.Days[i].Day == day && sum.Days[i].Scanned > 0 {
				d.Then = &sum.Days[i]
			}
		}
		if n := len(sum.Days); n > 0 && sum.Days[n-1].Scanned > 0 {
			d.Cur = &sum.Days[n-1]
		}
		ups, err := patchstate.ByUpdate(ctx, s.DB)
		if err != nil {
			return nil, err
		}
		d.Widespread = patchstate.Widespread(ups, d.Fleet)
	}
	if d.OpenAlerts, d.Raised, err = AlertSummary(ctx, s.DB, d.Since); err != nil {
		return nil, err
	}
	d.Changes, err = software.Recent(ctx, s.DB, d.Since.Unix(), software.MaxLimit)
	return d, err
}

// Compose words the mail.
func (d *SummaryData) Compose() SummaryMail {
	t := d.Totals
	date := d.Now.In(d.Zone).Format(time.DateOnly)
	m := SummaryMail{Attention: len(d.Attention), Devices: t.Devices}
	switch {
	case t.Devices == 0:
		m.Subject = fmt.Sprintf("[MMP] Patch summary %s: no devices", date)
	case len(d.Attention) == 0:
		m.Subject = fmt.Sprintf("[MMP] Patch summary %s: all %d devices fully patched", date, t.Devices)
	default:
		m.Subject = fmt.Sprintf("[MMP] Patch summary %s: %d of %d devices need attention", date, len(d.Attention), t.Devices)
	}
	var b strings.Builder
	p := func(f string, a ...any) { fmt.Fprintf(&b, f, a...) }
	p("ManageMyPrem patch summary\n")
	p("Made %s, covering the time since %s.\n", d.Now.Format("2006-01-02 15:04 UTC"), d.Since.Format("2006-01-02 15:04 UTC"))

	p("\nDEVICES (%d active)\n", t.Devices)
	if t.Devices == 0 {
		p("  No active devices.\n")
	} else {
		crit := ""
		if t.MissingSec > 0 {
			crit = fmt.Sprintf("  (%d of them missing %s)", t.MissingCrit, patchstate.GroupCritical)
		}
		b.WriteString(table("  ", [][]string{
			{"Fully patched", fmt.Sprintf("%d of %d", t.UpToDate, t.Devices)},
			{"Missing security updates", fmt.Sprint(t.MissingSec) + crit},
			{"Restart pending", fmt.Sprint(t.Restart)},
			{"Scan too old (over " + d.MaxAgeDays + " days)", fmt.Sprint(t.ScanTooOld)},
			{"Security status unknown", fmt.Sprint(t.Unknown)},
			{"Never scanned", fmt.Sprint(t.NeverScanned)},
		}))
	}

	if d.Then != nil && d.Cur != nil {
		p("\nCHANGE SINCE %s\n", d.Since.Format(time.DateOnly))
		p("  Devices missing security updates: %d then, %d now (%s)\n", d.Then.MissingSecurity, d.Cur.MissingSecurity, delta(d.Cur.MissingSecurity-d.Then.MissingSecurity))
		p("  Of those, missing %s: %d then, %d now (%s)\n", patchstate.GroupCritical, d.Then.MissingCritical, d.Cur.MissingCritical, delta(d.Cur.MissingCritical-d.Then.MissingCritical))
		p("  (Devices with a scan not older than %s days, as the Overview chart counts them.)\n", d.MaxAgeDays)
	}

	if len(d.Attention) > 0 {
		p("\nNEEDS ATTENTION (%d of %d devices, worst first)\n", len(d.Attention), t.Devices)
		rows := [][]string{{"HOST", "STATUS", "MISSING", "LAST SCAN (UTC)"}}
		for i, dev := range d.Attention {
			if i == summaryAttentionRows {
				break
			}
			host := dev.Hostname
			if host == "" {
				host = dev.DeviceID
			}
			last := "never"
			if dev.Scan != nil {
				last = time.Unix(dev.Scan.ScannedAt, 0).UTC().Format("2006-01-02 15:04")
			}
			rows = append(rows, []string{clean(host, 40), statusText[dev.Status], missingText(dev.Scan), last})
		}
		b.WriteString(table("  ", rows))
		if n := len(d.Attention) - summaryAttentionRows; n > 0 {
			p("  ... and %d more\n", n)
		}
	}

	if len(d.Widespread) > 0 {
		p("\nMOST WIDESPREAD MISSING SECURITY UPDATES (top %d; devices with a scan that is too old are left out)\n", summaryWidespreadRows)
		rows := [][]string{{"DEVICES", "UPDATE"}}
		for i, u := range d.Widespread {
			if i == summaryWidespreadRows {
				break
			}
			rows = append(rows, []string{fmt.Sprintf("%d of %d", len(u.Devices), t.Devices), updateText(u)})
		}
		b.WriteString(table("  ", rows))
		if n := len(d.Widespread) - summaryWidespreadRows; n > 0 {
			p("  ... and %d more\n", n)
		}
	}

	p("\nALERTS\n")
	if len(d.OpenAlerts) == 0 {
		p("  Open alerts: none\n")
	} else {
		total := 0
		var parts []string
		for _, a := range d.OpenAlerts {
			total += a.N
			parts = append(parts, fmt.Sprintf("%d %s", a.N, clean(a.Severity, 16)))
		}
		p("  Open alerts: %d (%s)\n", total, strings.Join(parts, ", "))
	}
	p("  Raised in the period: %d\n", d.Raised)

	p("\nINSTALLED SOFTWARE CHANGES IN THE PERIOD\n")
	if len(d.Changes) == 0 {
		p("  None.\n")
	} else {
		counts := map[string]int{}
		for _, c := range d.Changes {
			counts[c.Change]++
		}
		more := ""
		if len(d.Changes) >= software.MaxLimit {
			more = "+"
		}
		var parts []string
		for _, k := range []string{software.ChangeInstalled, software.ChangeUpgraded, software.ChangeDowngraded, software.ChangeChanged, software.ChangeRemoved} {
			if counts[k] > 0 {
				parts = append(parts, fmt.Sprintf("%d%s %s", counts[k], more, k))
			}
		}
		p("  %s\n", strings.Join(parts, ", "))
		rows := [][]string{{"HOST", "SOFTWARE", "CHANGE", "VERSION"}}
		for i, c := range d.Changes {
			if i == summarySoftwareRows {
				break
			}
			host := c.Hostname
			if host == "" {
				host = c.DeviceID
			}
			rows = append(rows, []string{clean(host, 40), clean(c.Name, 50), c.Change, clean(orDash(c.From), 40) + " → " + clean(orDash(c.To), 40)})
		}
		b.WriteString(table("  ", rows))
		if n := len(d.Changes) - summarySoftwareRows; n > 0 {
			p("  ... and %d%s more\n", n, more)
		}
	}

	b.WriteString("\n-- \nSent by ManageMyPrem. Who gets the patch summary, and when, is set on the Notifications page.\n")
	if d.GUIURL != "" {
		b.WriteString("Overview: " + d.GUIURL + "/\n")
	}
	m.Body = b.String()
	return m
}

var statusText = map[string]string{
	patchstate.StatusNeverScanned:    "never scanned",
	patchstate.StatusScanTooOld:      "scan too old",
	patchstate.StatusMissingCritical: "missing critical",
	patchstate.StatusMissingSecurity: "missing security",
	patchstate.StatusRestartPending:  "restart pending",
	patchstate.StatusUnknown:         "security unknown",
	patchstate.StatusUpToDate:        "up to date",
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func delta(n int) string {
	switch {
	case n > 0:
		return fmt.Sprintf("+%d", n)
	case n < 0:
		return fmt.Sprintf("%d", n)
	}
	return "no change"
}

// clean makes device text one line of at most n bytes.
func clean(s string, n int) string { return strings.Join(strings.Fields(oneLine(s, n)), " ") }

// missingText words a scan's counts shortly: "1 critical security, 3 security, 1 non-security" ("+": lower bounds).
func missingText(sc *patchstate.Scan) string {
	if sc == nil {
		return "-"
	}
	plus := ""
	if !sc.Exact {
		plus = "+"
	}
	var parts []string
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
	return strings.Join(parts, ", ")
}

// updateText names a missing update: a Windows update by its KB and title, a package by name and versions.
func updateText(u patchstate.UpdateRow) string {
	if u.Kind == patchstate.KindPkg {
		to := clean(u.To, 40)
		froms := map[string]bool{}
		from := ""
		for _, dv := range u.Devices {
			froms[dv.From] = true
			from = dv.From
		}
		s := clean(u.Name, 60) + " → " + to
		if len(froms) == 1 && from != "" {
			s = clean(u.Name, 60) + " " + clean(from, 40) + " → " + to
		}
		return s
	}
	s := clean(u.Title, 90)
	if u.KB != "" {
		s = clean(u.KB, 16) + " " + s
	}
	if u.Severity != "" {
		s += " (" + clean(u.Severity, 16) + ")"
	}
	return s
}

// table lays rows out in columns padded to the widest cell; the last column is not padded.
func table(indent string, rows [][]string) string {
	if len(rows) == 0 {
		return ""
	}
	cols := 0
	for _, r := range rows {
		cols = max(cols, len(r))
	}
	w := make([]int, cols)
	for _, r := range rows {
		for i, c := range r {
			w[i] = max(w[i], utf8.RuneCountInString(c))
		}
	}
	var b strings.Builder
	for _, r := range rows {
		b.WriteString(indent)
		for i, c := range r {
			b.WriteString(c)
			if i < len(r)-1 {
				b.WriteString(strings.Repeat(" ", w[i]-utf8.RuneCountInString(c)+2))
			}
		}
		b.WriteString("\n")
	}
	return b.String()
}

// SummaryRecipients returns the enabled recipients with the patch-summary tick.
func SummaryRecipients(ctx context.Context, q db.Querier) ([]Recipient, error) {
	all, err := ListRecipients(ctx, q)
	if err != nil {
		return nil, err
	}
	var out []Recipient
	for _, r := range all {
		if r.Enabled && r.Summary {
			out = append(out, r)
		}
	}
	return out, nil
}

// BuildSummary reads the data and composes the mail for the current schedule.
func (s *Service) BuildSummary(ctx context.Context) (SummaryMail, error) {
	sc, err := GetSchedule(ctx, s.DB)
	if err != nil {
		return SummaryMail{}, err
	}
	d, err := s.GatherSummary(ctx, sc)
	if err != nil {
		return SummaryMail{}, err
	}
	return d.Compose(), nil
}

// insertSummary queues the mail for the addresses in tx; recipient IDs may be nil (a one-off address).
func insertSummary(ctx context.Context, tx *sql.Tx, now time.Time, m SummaryMail, to []Recipient) error {
	for _, rc := range to {
		var rid any
		if rc.ID != 0 {
			rid = rc.ID
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO notify_outbox (recipient_id, address, kind, subject, body, alert_ids, severity, state, attempts,
			next_attempt_at, created_at) VALUES (?, ?, 'summary', ?, ?, '[]', '', 'queued', 0, ?, ?)`, rid, rc.Address, m.Subject, m.Body, now, now); err != nil {
			return err
		}
	}
	return nil
}

// SendSummary queues the patch summary now, outside the schedule (the last slot sent is not touched): to the enabled
// recipients with the tick when to is "", else to that one address. The worker sends the mails within a minute, with the
// same retries as every mail. It appends a notify.summary audit row with the count and returns how many mails were
// queued (0 when nobody has the tick).
func (s *Service) SendSummary(ctx context.Context, actor, to string) (int, error) {
	var rcs []Recipient
	if to != "" {
		a, err := ValidAddress(to)
		if err != nil {
			return 0, err
		}
		rcs = []Recipient{{Address: a}}
		if r, err := FindRecipient(ctx, s.DB, a); err == nil {
			rcs[0].ID = r.ID
		}
	} else {
		var err error
		if rcs, err = SummaryRecipients(ctx, s.DB); err != nil {
			return 0, err
		}
		if len(rcs) == 0 {
			return 0, nil
		}
	}
	m, err := s.BuildSummary(ctx)
	if err != nil {
		return 0, err
	}
	now := s.now()
	err = db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
		if err := insertSummary(ctx, tx, now, m, rcs); err != nil {
			return err
		}
		addrs := make([]string, len(rcs))
		for i, r := range rcs {
			addrs[i] = r.Address
		}
		return audit.Append(ctx, tx, actor, "notify.summary", "notify_summary", map[string]any{"to": addrs, "subject": m.Subject})
	})
	if err != nil {
		return 0, err
	}
	return len(rcs), nil
}

// summaryTick queues the scheduled summary when a slot is due (Schedule.Due) and marks the slot in the same
// transaction, so a slot is sent once whatever happens to the worker. The first time ever it only marks the newest
// slot: no backlog from before the feature existed.
func (s *Service) summaryTick(ctx context.Context) (int, error) {
	sc, err := GetSchedule(ctx, s.DB)
	if err != nil {
		return 0, err
	}
	now := s.now()
	last, known, err := LastSlot(ctx, s.DB)
	if err != nil {
		return 0, err
	}
	if !known {
		slot, ok := sc.Latest(now)
		if !ok {
			slot = now
		}
		return 0, db.Tx(ctx, s.DB, func(tx *sql.Tx) error { return markSlot(ctx, tx, slot, true) })
	}
	slot, due := sc.Due(now, last)
	if !due {
		return 0, nil
	}
	rcs, err := SummaryRecipients(ctx, s.DB)
	if err != nil {
		return 0, err
	}
	var m SummaryMail
	if len(rcs) > 0 {
		d, err := s.GatherSummary(ctx, sc)
		if err != nil {
			return 0, err
		}
		m = d.Compose()
	}
	n := 0
	err = db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
		if err := markSlot(ctx, tx, slot, false); err != nil {
			return err
		}
		n = len(rcs)
		return insertSummary(ctx, tx, now, m, rcs)
	})
	if err == sql.ErrNoRows { // another pass took the slot
		return 0, nil
	}
	if err == nil {
		s.logf("notify: patch summary for the slot %s queued for %d recipient(s)", slot.Format(time.RFC3339), n)
	}
	return n, err
}
