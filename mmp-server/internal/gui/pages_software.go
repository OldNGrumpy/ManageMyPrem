// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"mmp/server/internal/software"
)

// The Software pages (docs/patch-status.md "Installed software"): the fleet's software, one title with the devices
// that have it, and the device page's Software tab. Names, versions and publishers come from devices: they go
// through html/template as text only, and links are built with url.Values.

const (
	softwareMaxRows   = 200 // titles listed before "N more"; the filter finds the rest
	softwareRecent    = 50  // recent changes listed on the Software page
	softwareRecentAge = 7 * 86400
	softwareItemsRows = 200 // a device's items before the rest folds away
	softwareVersions  = 3   // versions named in a title row
)

// clientWithSoftware is the first client version that sends the software lists.
const clientWithSoftware = "0.15.0-alpha.12"

func softwareHref(kind, name string) string {
	v := url.Values{}
	v.Set("kind", kind)
	v.Set("name", name)
	return "/software/title?" + v.Encode()
}

func kindLabel(kind string) string {
	if kind == software.KindPkg {
		return "Linux package"
	}
	return "Windows program"
}

func versionText(v string) string {
	if v == "" {
		return "no version"
	}
	return v
}

// archText words a package's architecture or a program's registry view.
func archText(kind, a string) string {
	if kind == software.KindProgram {
		switch a {
		case "hklm":
			return "64-bit"
		case "hklm_wow6432":
			return "32-bit"
		}
	}
	return a
}

type swVersion struct {
	Text    string
	Devices int
}

type swTitle struct {
	Kind, Name, Publisher, Href string
	KindText                    string
	Devices                     int
	Versions                    []swVersion
	MoreVersions                int
	NVersions                   int
	FirstSeenAt                 int64
}

func viewOfTitle(t software.Title) swTitle {
	v := swTitle{Kind: t.Kind, Name: t.Name, Publisher: t.Publisher, Href: softwareHref(t.Kind, t.Name), KindText: kindLabel(t.Kind),
		Devices: t.Devices, NVersions: len(t.Versions), FirstSeenAt: t.FirstSeenAt}
	for i, vc := range t.Versions {
		if i < softwareVersions {
			v.Versions = append(v.Versions, swVersion{versionText(vc.Version), vc.Devices})
		}
	}
	v.MoreVersions = len(t.Versions) - len(v.Versions)
	return v
}

// swChange is one row of a change table.
type swChange struct {
	software.Change
	Verb, Tone       string
	Href, DevHref    string
	Host, Arch       string
	FromText, ToText string
	LikelyText       string
}

// swChanges is a change table: the columns it shows and what it says when empty.
type swChanges struct {
	Rows       []swChange
	Name, Host bool
	Empty      string
}

func (s *Server) viewOfChanges(cs []software.Change, showName, showHost bool, empty string) swChanges {
	out := make([]swChange, 0, len(cs))
	for _, c := range cs {
		v := swChange{Change: c, Href: softwareHref(c.Kind, c.Name), DevHref: "/devices/" + c.DeviceID + "?tab=software", Host: c.Hostname,
			Arch: archText(c.Kind, c.Arch)}
		if v.Host == "" {
			v.Host = shortID(c.DeviceID)
		}
		switch c.Change {
		case software.ChangeInstalled:
			v.Verb, v.Tone = "Installed", "ok"
		case software.ChangeRemoved:
			v.Verb, v.Tone = "Removed", "bad"
		case software.ChangeUpgraded:
			v.Verb, v.Tone = "Upgraded", "info"
		case software.ChangeDowngraded:
			v.Verb, v.Tone = "Downgraded", "warn"
		default:
			v.Verb, v.Tone = "Changed", "idle"
		}
		v.FromText, v.ToText = versionText(c.From), versionText(c.To)
		switch c.LikelyAction {
		case "pkg.upgrade":
			v.LikelyText = "a package upgrade job"
		case "wua.install":
			v.LikelyText = "a Windows update install job"
		}
		out = append(out, v)
	}
	return swChanges{Rows: out, Name: showName, Host: showHost, Empty: empty}
}

type softwarePage struct {
	Q, Kind                 string
	Chips                   []chipLink
	Titles                  []swTitle
	Total, More             int
	Recent                  swChanges
	RecentMax               int
	ActiveDevices, WithList int
	TruncatedDevices        int
	NoLists                 bool // no active device has sent a list yet
	ClientVersion           string
	NotSent                 int
	RecentFull              bool
	Filtered                bool
	CSVHref                 string // the export of the table, with the same filters
}

func softwareChipHref(kind, q string) string {
	v := url.Values{}
	if kind != "" {
		v.Set("kind", kind)
	}
	if q != "" {
		v.Set("q", q)
	}
	if len(v) == 0 {
		return "/software"
	}
	return "/software?" + v.Encode()
}

func (s *Server) softwarePage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q, kind := softwareFilter(r)
	all, err := software.Fleet(ctx, s.DB, software.FleetFilter{Search: q})
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	counts := map[string]int{}
	var shown []software.Title
	for _, t := range all {
		counts[""]++
		counts[t.Kind]++
		if kind == "" || t.Kind == kind {
			shown = append(shown, t)
		}
	}
	p := softwarePage{Q: q, Kind: kind, Total: len(shown), ClientVersion: clientWithSoftware, RecentMax: softwareRecent, Filtered: q != "" || kind != "",
		CSVHref: strings.Replace(softwareChipHref(kind, q), "/software", "/software.csv", 1)}
	for _, t := range shown {
		if len(p.Titles) == softwareMaxRows {
			break
		}
		p.Titles = append(p.Titles, viewOfTitle(t))
	}
	p.More = len(shown) - len(p.Titles)
	for _, c := range []struct{ key, label string }{{"", "All"}, {software.KindProgram, "Windows programs"}, {software.KindPkg, "Linux packages"}} {
		p.Chips = append(p.Chips, chipLink{Label: c.label, Href: softwareChipHref(c.key, q), On: c.key == kind, N: counts[c.key]})
	}
	s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM devices WHERE state = 'active'").Scan(&p.ActiveDevices)
	s.DB.QueryRowContext(ctx, `SELECT COUNT(DISTINCT st.device_id) FROM device_software_state st JOIN devices d ON d.device_id = st.device_id AND d.state = 'active'
		WHERE st.inventory_seq > 0`).Scan(&p.WithList)
	s.DB.QueryRowContext(ctx, `SELECT COUNT(DISTINCT st.device_id) FROM device_software_state st JOIN devices d ON d.device_id = st.device_id AND d.state = 'active'
		WHERE st.inventory_seq > 0 AND st.truncated`).Scan(&p.TruncatedDevices)
	p.NoLists = p.WithList == 0
	p.NotSent = p.ActiveDevices - p.WithList
	rec, err := software.Recent(ctx, s.DB, s.now().Unix()-softwareRecentAge, softwareRecent)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	var recent []software.Change // the kind and the search narrow the changes too
	for _, c := range rec {
		if (kind == "" || c.Kind == kind) && (q == "" || containsFold(c.Name, q)) {
			recent = append(recent, c)
		}
	}
	p.RecentFull = len(rec) == softwareRecent
	p.Recent = s.viewOfChanges(recent, true, true, "No software change was seen in the last 7 days.")
	s.render(w, r, "software", "Software", "software", p)
}

type swInstall struct {
	software.Install
	Host, DevHref, Arch string
}

type softwareTitlePage struct {
	Kind, Name, KindText, Publisher string
	Installs                        []swInstall
	DeviceCount, VersionCount       int
	Versions                        []swVersion
	History                         swChanges
	HistoryMax                      int
	HistoryCapped                   bool
}

func (s *Server) softwareTitle(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	kind, name := r.URL.Query().Get("kind"), r.URL.Query().Get("name")
	if (kind != software.KindPkg && kind != software.KindProgram) || name == "" {
		s.fail(w, r, http.StatusNotFound, errors.New("no such software"))
		return
	}
	inst, err := software.Devices(ctx, s.DB, kind, name)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	hist, err := software.TitleHistory(ctx, s.DB, kind, name, software.DefaultLimit)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	if len(inst) == 0 && len(hist) == 0 {
		s.fail(w, r, http.StatusNotFound, errors.New("no active device has or had this software"))
		return
	}
	p := softwareTitlePage{Kind: kind, Name: name, KindText: kindLabel(kind), History: s.viewOfChanges(hist, false, true, "No change has been seen on the devices yet."),
		HistoryMax: software.DefaultLimit, HistoryCapped: len(hist) == software.DefaultLimit}
	devs, vers := map[string]bool{}, map[string]*swVersion{}
	var order []string
	for _, in := range inst {
		p.Installs = append(p.Installs, swInstall{Install: in, Host: orID(in.Hostname, in.DeviceID), DevHref: "/devices/" + in.DeviceID + "?tab=software", Arch: archText(kind, in.Arch)})
		if p.Publisher == "" {
			p.Publisher = in.Publisher
		}
		if !devs[in.DeviceID+"\x00"+in.Version] {
			devs[in.DeviceID+"\x00"+in.Version] = true
			v := vers[in.Version]
			if v == nil {
				v = &swVersion{Text: versionText(in.Version)}
				vers[in.Version] = v
				order = append(order, in.Version)
			}
			v.Devices++
		}
	}
	seen := map[string]bool{}
	for _, in := range inst {
		seen[in.DeviceID] = true
	}
	p.DeviceCount, p.VersionCount = len(seen), len(order)
	for _, v := range order {
		p.Versions = append(p.Versions, *vers[v])
	}
	s.render(w, r, "softwaretitle", name+" – Software", "software", p)
}

func orID(host, id string) string {
	if host == "" {
		return shortID(id)
	}
	return host
}

// devSoftware is the device page's Software tab.
type devSoftware struct {
	NoList        bool // the device never sent a software list (an older client)
	ClientVersion string
	Lists         []swList
	Items, More   []swItem
	Total         int
	History       swChanges
	HistoryMax    int
	HistoryCapped bool
}

type swList struct {
	Label      string
	SeenAt     int64
	BaselineAt int64
	Items      int
	Truncated  bool
}

type swItem struct {
	software.Item
	Href, Arch, KindText string
	Moved                bool // first seen is not the time this version came
}

func (s *Server) devSoftware(ctx context.Context, id string) (*devSoftware, error) {
	d, err := software.Device(ctx, s.DB, id)
	if err != nil {
		return nil, err
	}
	hist, err := software.History(ctx, s.DB, id, software.DefaultLimit, 0)
	if err != nil {
		return nil, err
	}
	v := &devSoftware{NoList: len(d.Lists) == 0, ClientVersion: clientWithSoftware, Total: len(d.Items), HistoryMax: software.DefaultLimit,
		HistoryCapped: len(hist) == software.DefaultLimit, History: s.viewOfChanges(hist, true, false, "No change has been seen since MMP first listed this device's software.")}
	for _, l := range d.Lists {
		lab := "Programs"
		if l.Kind == software.KindPkg {
			lab = "Packages"
		}
		v.Lists = append(v.Lists, swList{Label: lab, SeenAt: l.SeenAt, BaselineAt: l.BaselineAt, Items: l.Items, Truncated: l.Truncated})
	}
	for i, it := range d.Items {
		x := swItem{Item: it, Href: softwareHref(it.Kind, it.Name), Arch: archText(it.Kind, it.Arch), KindText: kindLabel(it.Kind), Moved: !it.Baseline && it.VersionSince != it.FirstSeenAt}
		if i < softwareItemsRows {
			v.Items = append(v.Items, x)
		} else {
			v.More = append(v.More, x)
		}
	}
	return v, nil
}
