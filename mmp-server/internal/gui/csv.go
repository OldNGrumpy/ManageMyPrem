// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui

import (
	"encoding/csv"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"mmp/server/internal/devlist"
	"mmp/server/internal/patchstate"
	"mmp/server/internal/software"
)

// CSV exports of the Updates and Software pages (docs/patch-status.md "Reports"). Each export is the page's table
// without the page's row limits, with the page's filters (the same query parameters), for the same permission (run).
// The file is UTF-8 with a byte order mark so that Excel reads it as UTF-8, quoted as RFC 4180 (encoding/csv, CRLF
// line ends), and every cell that could be read as a formula is made harmless (csvCell): names, titles and versions come
// from devices. Times are UTC, ISO 8601. Exports are reads: like the pages they aren't written to the audit log (the GUI audits
// changes and refused changes; a refused read is only in the server log).

// csvCell makes a cell safe for a spreadsheet: a cell that starts with =, +, -, @, a tab or a carriage return would be
// run as a formula by Excel, LibreOffice or Sheets, so it gets a single quote in front (the OWASP rule). The quote is
// part of the data in a plain CSV reader; that is the price of a file a person opens in a spreadsheet.
func csvCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

var fileNameBad = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// csvName makes the part of a file name that comes from a host name: letters, digits, dot, dash and underscore only.
func csvName(s string) string {
	s = strings.Trim(fileNameBad.ReplaceAllString(s, "-"), "-.")
	if len(s) > 40 {
		s = s[:40]
	}
	return s
}

// csvTime writes Unix seconds as UTC ISO 8601; "" for 0.
func csvTime(t int64) string {
	if t <= 0 {
		return ""
	}
	return time.Unix(t, 0).UTC().Format(time.RFC3339)
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// sendCSV writes a CSV file: what is the part of the file name after "mmp-", the date is the server's today.
func (s *Server) sendCSV(w http.ResponseWriter, what string, header []string, rows [][]string, truncated bool) {
	date := s.now().In(s.location()).Format("20060102")
	h := w.Header()
	h.Set("Content-Type", "text/csv; charset=utf-8")
	h.Set("Content-Disposition", "attachment; filename=mmp-"+what+"-"+date+".csv")
	if truncated {
		h.Set("X-MMP-Export-Truncated", "yes")
	}
	w.Write([]byte("\xEF\xBB\xBF"))
	cw := csv.NewWriter(w)
	cw.UseCRLF = true
	put := func(rec []string) {
		out := make([]string, len(rec))
		for i, c := range rec {
			out[i] = csvCell(c)
		}
		cw.Write(out)
	}
	put(header)
	for _, r := range rows {
		put(r)
	}
	cw.Flush()
}

// location is the server's time zone (config time_zone), UTC when none is set or the name isn't known.
func (s *Server) location() *time.Location {
	if l, err := time.LoadLocation(s.zone()); err == nil {
		return l
	}
	return time.UTC
}

func hostOrID(host, id string) string {
	if host == "" {
		return id
	}
	return host
}

func optInt(v *int64) string {
	if v == nil {
		return ""
	}
	return strconv.FormatInt(*v, 10)
}

// updatesCSV is the Updates page, both views, as a file: GET /updates.csv with view, f, q and cls like the page.
func (s *Server) updatesCSV(w http.ResponseWriter, r *http.Request) {
	p, ups, err := s.updatesData(r)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	if p.View == "device" {
		header := []string{"host", "OS", "status", "critical security", "security", "non-security", "total", "exact", "last scan UTC", "restart pending", "device id"}
		var rows [][]string
		for _, d := range p.Devices {
			row := []string{hostOrID(d.Hostname, d.DeviceID), d.OS, stateOf(d.Status).Phrase, "", "", "", "", "", "", "", d.DeviceID}
			if sc := d.Scan; sc != nil {
				row[3], row[4], row[5] = optInt(sc.Critical), optInt(sc.Security), strconv.FormatInt(sc.Other, 10)
				if sc.Security == nil && sc.SecurityKnown != nil && !*sc.SecurityKnown {
					row[4] = "unknown"
				}
				row[6], row[7], row[8] = strconv.FormatInt(sc.Total, 10), yesNo(sc.Exact), csvTime(sc.ScannedAt)
			}
			if d.RebootKnown {
				row[9] = yesNo(d.RebootPending)
			}
			rows = append(rows, row)
		}
		s.sendCSV(w, "updates-by-device", header, rows, false)
		return
	}
	header := []string{"kind", "kb or package", "update id", "title", "classification", "severity", "severity group", "needs restart", "devices", "hosts"}
	var rows [][]string
	for _, u := range ups {
		row := []string{"Windows", u.KB, u.UpdateID, u.Title, patchstate.ClassificationLabel(u.Class), u.Severity, "", "", strconv.Itoa(len(u.Devices)), ""}
		switch {
		case u.Kind == patchstate.KindPkg:
			row[0], row[1], row[2], row[3], row[4], row[5] = u.Manager, u.Name, "", u.Name+" → "+u.To, "", ""
			row[6] = "unknown"
			if u.Security != nil {
				row[6] = map[bool]string{true: patchstate.GroupSecurity, false: patchstate.GroupOther}[*u.Security]
				row[5] = map[bool]string{true: "security", false: "non-security"}[*u.Security]
			}
		case u.Severity == "Critical":
			row[6] = patchstate.GroupCritical
		case isSecurityUpdate(u):
			row[6] = patchstate.GroupSecurity
		default:
			row[6] = patchstate.GroupOther
		}
		if u.Kind != patchstate.KindPkg {
			row[7] = map[string]string{"always": "yes", "may": "maybe", "never": "no"}[u.Reboot]
		}
		var hosts []string
		for _, d := range u.Devices {
			hosts = append(hosts, hostOrID(d.Hostname, d.DeviceID))
		}
		row[9] = strings.Join(hosts, "; ")
		rows = append(rows, row)
	}
	s.sendCSV(w, "updates-by-update", header, rows, false)
}

// deviceUpdatesCSV is the device page's Updates tab: the missing updates of the newest scan.
func (s *Server) deviceUpdatesCSV(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	d, err := patchstate.Device(r.Context(), s.DB, id, s.now())
	if errors.Is(err, patchstate.ErrNotFound) {
		s.fail(w, r, http.StatusNotFound, err)
		return
	} else if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	host := hostOrID(d.Hostname, id)
	header := []string{"host", "kind", "kb or package", "update id", "title", "severity", "classification", "size bytes", "needs restart", "installed version", "available version", "security"}
	var rows [][]string
	for _, m := range d.Missing {
		row := []string{host, "Windows", m.KB, m.UpdateID, m.Title, m.Severity, patchstate.ClassificationLabel(m.Class), "", "", "", "", ""}
		if m.Size > 0 {
			row[7] = strconv.FormatInt(m.Size, 10)
		}
		if m.Kind == patchstate.KindPkg {
			row[1], row[2], row[3], row[4], row[5], row[6], row[7] = "package", m.Name, "", m.Name, "", "", ""
			row[9], row[10] = m.From, m.To
			row[11] = "unknown"
			if m.Security != nil {
				row[11] = yesNo(*m.Security)
			}
		} else {
			row[8] = map[string]string{"always": "yes", "may": "maybe", "never": "no"}[m.Reboot]
		}
		rows = append(rows, row)
	}
	name := csvName(d.Hostname)
	if name == "" {
		name = csvName(id)
	}
	s.sendCSV(w, "updates-"+name, header, rows, false)
}

// softwareTitlesCSV is the Software page's table: GET /software.csv with kind and q like the page.
func (s *Server) softwareTitlesCSV(w http.ResponseWriter, r *http.Request) {
	q, kind := softwareFilter(r)
	all, err := software.Fleet(r.Context(), s.DB, software.FleetFilter{Search: q})
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	header := []string{"kind", "name", "publisher", "devices", "versions", "first seen UTC"}
	var rows [][]string
	for _, t := range all {
		if kind != "" && t.Kind != kind {
			continue
		}
		var vs []string
		for _, v := range t.Versions {
			vs = append(vs, versionText(v.Version)+":"+strconv.Itoa(v.Devices))
		}
		rows = append(rows, []string{kindLabel(t.Kind), t.Name, t.Publisher, strconv.Itoa(t.Devices), strings.Join(vs, "; "), csvTime(t.FirstSeenAt)})
	}
	s.sendCSV(w, "software", header, rows, false)
}

// softwareFilter reads the kind and search filters of the Software page.
func softwareFilter(r *http.Request) (q, kind string) {
	q = strings.TrimSpace(r.URL.Query().Get("q"))
	if len(q) > 200 {
		q = q[:200]
	}
	kind = r.URL.Query().Get("kind")
	if kind != software.KindPkg && kind != software.KindProgram {
		kind = ""
	}
	return q, kind
}

// deviceSoftwareCSV is the device page's Software tab: what is installed now.
func (s *Server) deviceSoftwareCSV(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	d, err := software.Device(r.Context(), s.DB, id)
	if errors.Is(err, software.ErrNotFound) {
		s.fail(w, r, http.StatusNotFound, err)
		return
	} else if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	host := hostOrID(d.Hostname, id)
	header := []string{"host", "kind", "name", "publisher", "arch", "version", "installed UTC", "first seen UTC", "there before MMP listed it", "install date reported"}
	var rows [][]string
	for _, it := range d.Items {
		rows = append(rows, []string{host, kindLabel(it.Kind), it.Name, it.Publisher, archText(it.Kind, it.Arch), it.Version, csvTime(it.VersionSince),
			csvTime(it.FirstSeenAt), yesNo(it.Baseline), it.InstallDate})
	}
	name := csvName(d.Hostname)
	if name == "" {
		name = csvName(id)
	}
	s.sendCSV(w, "software-"+name, header, rows, false)
}

// sinceOf reads the since parameter of a changes export: Unix seconds, a date (UTC midnight) or an RFC 3339 time;
// without it, the last 7 days like the Software page.
func (s *Server) sinceOf(r *http.Request) (int64, error) {
	v := strings.TrimSpace(r.URL.Query().Get("since"))
	if v == "" {
		return s.now().Unix() - softwareRecentAge, nil
	}
	if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 0 {
		return n, nil
	}
	for _, layout := range []string{time.DateOnly, time.RFC3339} {
		if t, err := time.ParseInLocation(layout, v, time.UTC); err == nil {
			return t.Unix(), nil
		}
	}
	return 0, errors.New("since must be a date (2026-12-01), an RFC 3339 time or Unix seconds")
}

// softwareChangesCSV is the software changes of all active devices, or of one device (/devices/{id}/software/changes.csv):
// GET /software/changes.csv?since=…&kind=…&q=….
func (s *Server) softwareChangesCSV(w http.ResponseWriter, r *http.Request) {
	since, err := s.sinceOf(r)
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, err)
		return
	}
	id, host := r.PathValue("id"), ""
	if id != "" {
		d, err := devlist.Show(r.Context(), s.DB, id)
		if err != nil {
			s.fail(w, r, http.StatusNotFound, err)
			return
		}
		host = csvName(d.Hostname)
	}
	q, kind := softwareFilter(r)
	cs, err := software.Export(r.Context(), s.DB, id, since)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	header := []string{"host", "kind", "name", "arch", "change", "from", "to", "seen UTC", "likely job", "likely job action"}
	var rows [][]string
	for _, c := range cs {
		if (kind != "" && c.Kind != kind) || (q != "" && !containsFold(c.Name, q)) {
			continue
		}
		rows = append(rows, []string{hostOrID(c.Hostname, c.DeviceID), kindLabel(c.Kind), c.Name, archText(c.Kind, c.Arch), c.Change, c.From, c.To,
			csvTime(c.SeenAt), c.LikelyJob, c.LikelyAction})
	}
	what := "software-changes"
	if host != "" {
		what += "-" + host
	}
	s.sendCSV(w, what, header, rows, len(cs) >= software.ExportLimit)
}
