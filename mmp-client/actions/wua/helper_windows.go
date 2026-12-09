// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build windows

package wua

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"runtime"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/windows/registry"

	"mmp/client/internal/winole"
)

// HelperMain is `mmp-executor wua-helper` (LLD Client 8.5): it reads a HelperReq on stdin and writes Msg lines on
// stdout. It runs in its own kill-on-close Job Object, COM in the multithreaded apartment on a locked thread (U10).
// It never starts the Update Orchestrator (U11) and never registers a service or changes a setting.
func HelperMain(in io.Reader, out io.Writer) int {
	w := bufio.NewWriter(out)
	emit := func(m Msg) {
		b, _ := json.Marshal(m)
		w.Write(append(b, '\n'))
		w.Flush()
	}
	var req HelperReq
	if err := json.NewDecoder(in).Decode(&req); err != nil {
		emit(Msg{Type: "error", Error: "request: " + err.Error()})
		return 2
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := winole.Init(); err != nil {
		emit(Msg{Type: "error", Error: err.Error()})
		return 1
	}
	defer winole.Uninit()

	// 1. Selection first, reported before any network call (R235).
	sel := selection(req.Mode)
	emit(sel)

	sess, err := winole.Create("Microsoft.Update.Session")
	if err != nil {
		emit(Msg{Type: "scan", HResult: hres(err), Error: err.Error()})
		return 1
	}
	defer sess.Release()
	sess.Put("ClientApplicationID", ClientAppID) // U6

	// 2. Scan (or the install's rescan in the same session, U3).
	searcher, err := sess.CallDispatch("CreateUpdateSearcher")
	if err != nil {
		emit(Msg{Type: "scan", HResult: hres(err), Error: err.Error()})
		return 1
	}
	defer searcher.Release()
	if err := searcher.Put("ServerSelection", sel.Selection); err != nil {
		emit(Msg{Type: "scan", HResult: hres(err), Error: "ServerSelection: " + err.Error()})
		return 1
	}
	if sel.Selection == SSOthers {
		if err := searcher.Put("ServiceID", sel.ServiceID); err != nil {
			emit(Msg{Type: "scan", HResult: hres(err), Error: "ServiceID: " + err.Error()})
			return 1
		}
	}
	searcher.Put("Online", true)
	res, err := searcher.CallDispatch("Search", Criteria)
	if err != nil {
		emit(Msg{Type: "scan", HResult: hres(err), Error: err.Error()})
		return 1
	}
	defer res.Release()
	coll, err := res.GetDispatch("Updates")
	if err != nil {
		emit(Msg{Type: "scan", HResult: hres(err), Error: err.Error()})
		return 1
	}
	defer coll.Release()
	n := int(coll.Int("Count"))
	var raws []RawUpdate
	var objs []*winole.Dispatch
	for i := 0; i < n; i++ {
		u, err := coll.GetDispatch("Item", i)
		if err != nil {
			continue
		}
		raws = append(raws, describe(u))
		objs = append(objs, u)
	}
	defer func() {
		for _, o := range objs {
			o.Release()
		}
	}()
	emit(Msg{Type: "scan", Updates: raws})
	if req.Op != "install" {
		return 0
	}

	// 3. Install (8.5 steps 1-6).
	kbs := map[string]bool{}
	for _, k := range req.KBs {
		kbs[strings.ToUpper(k)] = true
	}
	hist := history(searcher, req.BootTime)
	before := pendingSources() // 8.6: the flags before MMP's install (N193)
	pending := len(before) > 0
	var rows []RawRow
	var sel2 []int // indexes into raws/objs to download and install
	for i, u := range raws {
		if !WantedKB(u, kbs, req.AllSecurity) {
			continue
		}
		kb, _ := KB(u.KBs).(string)
		row := RawRow{UpdateID: u.UpdateID, KB: kb, Severity: u.Severity}
		if by, staged := hist.stagedBy(UpdateID(u.UpdateID)); pending && staged { // U14
			row.Result, row.InstalledBy = "staged_by_os", by
			rows = append(rows, row)
			continue
		}
		sel2 = append(sel2, i)
		rows = append(rows, row)
	}
	rowOf := func(i int) *RawRow {
		id := UpdateID(raws[i].UpdateID)
		for k := range rows {
			if UpdateID(rows[k].UpdateID) == id {
				return &rows[k]
			}
		}
		return nil
	}
	failAll := func(idx []int, reason, hresult string) {
		for _, i := range idx {
			r := rowOf(i)
			r.Result, r.Reason, r.HResult = "failed", reason, hresult
		}
	}
	reboot := false
	if len(sel2) > 0 {
		reboot = install(sess, objs, sel2, failAll, rowOf, hist)
	}
	for k := range rows {
		if rows[k].Result == "" {
			rows[k].Result, rows[k].Reason = "failed", "timeout"
		}
	}
	emit(Msg{Type: "install", Rows: rows, RebootRequired: reboot, PendingBefore: before, PendingAfter: pendingSources()})
	return 0
}

// selection decides the server selection (8.5, U4): respect = ssDefault; mmp = Microsoft Update (ssOthers) if its
// service is registered, otherwise ssWindowsUpdate. It also reports whether MU is registered and the default AU
// service, for the respect-mode source without policy.
func selection(mode string) Msg {
	m := Msg{Type: "selection", Selection: SSDefault}
	if sm, err := winole.Create("Microsoft.Update.ServiceManager"); err == nil {
		if svcs, err := sm.GetDispatch("Services"); err == nil {
			n := int(svcs.Int("Count"))
			for i := 0; i < n; i++ {
				s, err := svcs.GetDispatch("Item", i)
				if err != nil {
					continue
				}
				if strings.EqualFold(s.String("ServiceID"), MUServiceID) {
					m.MURegistered = true
					m.MUDefault = s.Bool("IsDefaultAUService")
				}
				s.Release()
			}
			svcs.Release()
		}
		sm.Release()
	}
	if mode == "mmp" {
		m.Selection = SSWindowsUpdate
		if m.MURegistered {
			m.Selection, m.ServiceID = SSOthers, MUServiceID
		}
	}
	return m
}

func describe(u *winole.Dispatch) RawUpdate {
	d := RawUpdate{Title: u.String("Title"), Severity: u.String("MsrcSeverity"), Size: u.Int("MaxDownloadSize")}
	if id, err := u.GetDispatch("Identity"); err == nil {
		d.UpdateID = id.String("UpdateID")
		id.Release()
	}
	if kb, err := u.GetDispatch("KBArticleIDs"); err == nil {
		n := int(kb.Int("Count"))
		for i := 0; i < n; i++ {
			if v, err := kb.Get("Item", i); err == nil {
				d.KBs = append(d.KBs, fmt.Sprint(v))
			}
		}
		kb.Release()
	}
	if ib, err := u.GetDispatch("InstallationBehavior"); err == nil {
		d.Reboot = ib.Int("RebootBehavior")
		ib.Release()
	}
	var classIDs []string
	if cs, err := u.GetDispatch("Categories"); err == nil {
		n := int(cs.Int("Count"))
		for i := 0; i < n; i++ {
			if c, err := cs.GetDispatch("Item", i); err == nil {
				d.Categories = append(d.Categories, c.String("Name"))
				id := c.String("CategoryID")
				if strings.EqualFold(id, SecurityCategoryID) {
					d.Security = true
				}
				if c.String("Type") == ClassificationType {
					classIDs = append(classIDs, id)
				}
				c.Release()
			}
		}
		cs.Release()
	}
	d.Class = Classification(classIDs)
	return d
}

func hres(err error) string {
	if h := winole.HResult(err); h != 0 {
		return fmt.Sprintf("0x%08X", h)
	}
	return ""
}

type histEntry struct {
	updateID, client string
	result           int64
	date             time.Time
}

type hist []histEntry

// history reads up to 500 WUA history rows (U6); empty slots are skipped.
func history(searcher *winole.Dispatch, bootTime int64) hist {
	total := searcher.Int("GetTotalHistoryCount")
	if total <= 0 {
		return nil
	}
	if total > 500 {
		total = 500
	}
	h, err := searcher.CallDispatch("QueryHistory", 0, int(total))
	if err != nil {
		return nil
	}
	defer h.Release()
	var out hist
	n := int(h.Int("Count"))
	for i := 0; i < n; i++ {
		e, err := h.GetDispatch("Item", i)
		if err != nil {
			continue
		}
		he := histEntry{client: e.String("ClientApplicationID"), result: e.Int("ResultCode")}
		if v, err := e.Get("Date"); err == nil {
			he.date, _ = v.(time.Time)
		}
		if id, err := e.GetDispatch("UpdateIdentity"); err == nil {
			he.updateID = UpdateID(id.String("UpdateID"))
			id.Release()
		}
		e.Release()
		if he.updateID == "" || he.date.Year() < 1900 {
			continue
		}
		if bootTime > 0 && he.date.Unix() < bootTime {
			he.result = -he.result // before this boot: not evidence of staging
		}
		out = append(out, he)
	}
	return out
}

// stagedBy: since the last boot another client installed this update and the history says in progress
// (orcInProgress, 1) (U14).
func (h hist) stagedBy(updateID string) (string, bool) {
	for _, e := range h {
		if e.updateID == updateID && e.result == 1 && e.client != ClientAppID {
			return e.client, true
		}
	}
	return "", false
}

// installedBy is the newest successful install of the update by another client (U2), for not_applicable rows.
func (h hist) installedBy(updateID string) string {
	var best histEntry
	for _, e := range h {
		r := e.result
		if r < 0 {
			r = -r
		}
		if e.updateID == updateID && (r == 2 || r == 3) && e.client != ClientAppID && e.date.After(best.date) {
			best = e
		}
	}
	return best.client
}

// pendingSources is 8.6 without PendingFileRenameOperations (U7): the sources that say a reboot is pending, CBS
// RebootPending, WindowsUpdate RebootRequired and ISystemInformation.RebootRequired.
func pendingSources() []string {
	out := []string{}
	for name, p := range map[string]string{
		SrcCBS: `SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`,
		SrcWU:  `SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`} {
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, p, registry.QUERY_VALUE); err == nil {
			k.Close()
			out = append(out, name)
		}
	}
	if si, err := winole.Create("Microsoft.Update.SystemInfo"); err == nil {
		defer si.Release()
		if si.Bool("RebootRequired") {
			out = append(out, SrcSystemInfo)
		}
	}
	sort.Strings(out)
	return out
}

// busyWaits are the installer-busy waits (U12): 1, 2, 4, 8, then 8 minutes, at most 30 minutes in total.
var busyWaits = []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 8 * time.Minute, 7 * time.Minute}

func waitNotBusy(inst *winole.Dispatch) bool {
	for _, d := range busyWaits {
		if !inst.Bool("IsBusy") {
			return true
		}
		time.Sleep(d)
	}
	return !inst.Bool("IsBusy")
}

const (
	orcSucceeded          = 2
	orcSucceededWithError = 3
	wuNotApplicable       = 0x80240017
)

// install downloads (one retry for failures, U16) and installs the selected updates, fills their rows and returns
// IInstallationResult.RebootRequired.
func install(sess *winole.Dispatch, objs []*winole.Dispatch, idx []int, failAll func([]int, string, string),
	rowOf func(int) *RawRow, h hist) bool {
	inst, err := sess.CallDispatch("CreateUpdateInstaller")
	if err != nil {
		failAll(idx, "", hres(err))
		return false
	}
	defer inst.Release()
	if !waitNotBusy(inst) { // U12, before downloading
		failAll(idx, "installer_busy", "")
		return false
	}
	for _, i := range idx { // EULAs only for the listed updates
		if !objs[i].Bool("EulaAccepted") {
			objs[i].Call("AcceptEula")
		}
	}
	toInstall := idx
	for attempt := 0; attempt < 2 && len(toInstall) > 0; attempt++ {
		failed := download(sess, objs, toInstall)
		if len(failed) == 0 {
			break
		}
		if attempt == 1 {
			var ok []int
			for _, i := range toInstall {
				if hr, bad := failed[i]; bad {
					r := rowOf(i)
					r.Result, r.Reason, r.HResult = "failed", "download_failed", hr
				} else {
					ok = append(ok, i)
				}
			}
			toInstall = ok
		}
	}
	if len(toInstall) == 0 {
		return false
	}
	if !waitNotBusy(inst) { // U12, before installing
		failAll(toInstall, "installer_busy", "")
		return false
	}
	coll, err := winole.Create("Microsoft.Update.UpdateColl")
	if err != nil {
		failAll(toInstall, "", hres(err))
		return false
	}
	defer coll.Release()
	for _, i := range toInstall {
		coll.Call("Add", objs[i])
	}
	inst.Put("ForceQuiet", true)
	if err := inst.PutRef("Updates", coll); err != nil {
		inst.Put("Updates", coll)
	}
	ir, err := inst.CallDispatch("Install")
	if err != nil {
		failAll(toInstall, "", hres(err))
		return false
	}
	defer ir.Release()
	reboot := ir.Bool("RebootRequired")
	for k, i := range toInstall {
		r := rowOf(i)
		ur, err := ir.CallDispatch("GetUpdateResult", k)
		if err != nil {
			r.Result, r.HResult = "failed", hres(err)
			continue
		}
		code, hr := ur.Int("ResultCode"), uint32(ur.Int("HResult"))
		ur.Release()
		switch {
		case code == orcSucceeded || code == orcSucceededWithError:
			r.Result = "installed"
		case hr == wuNotApplicable:
			r.Result, r.InstalledBy = "not_applicable", h.installedBy(UpdateID(r.UpdateID)) // U2
		default:
			r.Result, r.HResult = "failed", fmt.Sprintf("0x%08X", hr)
		}
	}
	return reboot
}

// download downloads idx; it returns the indexes that failed with their HRESULT.
func download(sess *winole.Dispatch, objs []*winole.Dispatch, idx []int) map[int]string {
	failed := map[int]string{}
	all := func(hr string) map[int]string {
		for _, i := range idx {
			failed[i] = hr
		}
		return failed
	}
	coll, err := winole.Create("Microsoft.Update.UpdateColl")
	if err != nil {
		return all(hres(err))
	}
	defer coll.Release()
	var need []int
	for _, i := range idx {
		if !objs[i].Bool("IsDownloaded") {
			coll.Call("Add", objs[i])
			need = append(need, i)
		}
	}
	if len(need) == 0 {
		return failed
	}
	dl, err := sess.CallDispatch("CreateUpdateDownloader")
	if err != nil {
		return all(hres(err))
	}
	defer dl.Release()
	if err := dl.PutRef("Updates", coll); err != nil {
		dl.Put("Updates", coll)
	}
	dr, err := dl.CallDispatch("Download")
	if err != nil {
		return all(hres(err))
	}
	defer dr.Release()
	for k, i := range need {
		ur, err := dr.CallDispatch("GetUpdateResult", k)
		if err != nil {
			failed[i] = hres(err)
			continue
		}
		code, hr := ur.Int("ResultCode"), uint32(ur.Int("HResult"))
		ur.Release()
		if code != orcSucceeded && code != orcSucceededWithError {
			failed[i] = fmt.Sprintf("0x%08X", hr)
		}
	}
	return failed
}
