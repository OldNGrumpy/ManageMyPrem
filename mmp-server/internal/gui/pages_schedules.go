// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"mmp/common/authz"
	"mmp/common/baseline"
	"mmp/common/payload"
	"mmp/common/risk"
	"mmp/server/internal/db"
	"mmp/server/internal/devlist"
	"mmp/server/internal/jobs"
	"mmp/server/internal/opsview"
	"mmp/server/internal/rbac"
	"mmp/server/internal/scheduler"
	"mmp/server/internal/settings"
)

// The schedule forms: New schedule (/schedules/new), Edit (/schedules/{id}/edit), and enable, disable, delete (with a
// confirmation page) and Plan now on the schedule page. Every change goes through package scheduler (Create, Update,
// SetEnabled, Delete, RunNow), which checks and audits it with the signed-in user as the actor.
//
// Permission: the routes need manage-devices (a webauthn-level session; the permission that guards the other
// server-wide settings), and the handler also needs run for the task on every device the schedule targets now: a
// schedule creates jobs unattended and repeatedly, so changing one is more than creating a job. Each POST that
// changes something needs a step-up (a sign-in within 5 minutes), like a job cancel; the Preview button changes
// nothing and needs none.

func init() { funcs["has"] = func(l []string, s string) bool { return slices.Contains(l, s) } }

// ---- the form

// schedForm is what the form submits, kept as text so a refused form comes back as it was typed.
type schedForm struct {
	Name, Task, Params               string
	Freq, MonthMode, Month, MonthDay string // MonthMode: weekday (the 2nd Tuesday) or day (day 15)
	DayOfMonth                       string // 1..31, or -1 = the last day
	Hour, Minute                     string
	Custom, TZ, Window, Validity     string
	Standing, Tags, Classes          string
	Days, Devices                    []string
	All                              bool
}

var (
	schedDays   = []string{"MO", "TU", "WE", "TH", "FR", "SA", "SU"}
	schedDayTxt = map[string]string{"MO": "Monday", "TU": "Tuesday", "WE": "Wednesday", "TH": "Thursday", "FR": "Friday", "SA": "Saturday", "SU": "Sunday"}
	schedMonths = []struct{ Val, Text string }{{"1", "first"}, {"2", "second"}, {"3", "third"}, {"4", "fourth"}, {"-1", "last"}}
	schedDoM    = func() []struct{ Val, Text string } {
		var out []struct{ Val, Text string }
		for i := 1; i <= 31; i++ {
			out = append(out, struct{ Val, Text string }{strconv.Itoa(i), strconv.Itoa(i)})
		}
		return append(out, struct{ Val, Text string }{"-1", "last day"})
	}()
	schedValid = []struct {
		S    int64
		Text string
	}{{3600, "1 hour"}, {10800, "3 hours"}, {28800, "8 hours"}, {86400, "24 hours"}, {604800, "7 days"}}
)

func readSchedForm(r *http.Request) schedForm {
	v := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	return schedForm{Name: v("name"), Task: v("task"), Params: strings.ReplaceAll(r.PostFormValue("params"), "\r\n", "\n"),
		Freq: v("freq"), MonthMode: v("monthmode"), DayOfMonth: v("dom"), Month: v("month"), MonthDay: v("monthday"), Hour: v("hour"), Minute: v("minute"), Custom: v("custom"), TZ: v("tz"),
		Window: v("window"), Validity: v("validity"), Standing: v("standing"), Tags: v("tags"), Classes: v("classes"),
		Days: r.PostForm["day"], Devices: r.PostForm["device"], All: r.PostFormValue("all") == "on"}
}

func (s *Server) defaultSchedForm() schedForm {
	return schedForm{Freq: "daily", MonthMode: "weekday", DayOfMonth: "1", Month: "2", MonthDay: "TU", Hour: "2", Minute: "0", TZ: s.zone(), Validity: "3600", Days: []string{"MO"}}
}

// rrule writes the recurrence the builder describes (or the custom text).
func (f schedForm) rrule() (string, error) {
	h, err := strconv.Atoi(f.Hour)
	if err != nil || h < 0 || h > 23 {
		if f.Freq != "custom" {
			return "", errors.New("the hour is a number from 0 to 23")
		}
	}
	m, err := strconv.Atoi(f.Minute)
	if err != nil || m < 0 || m > 59 {
		if f.Freq != "custom" {
			return "", errors.New("the minute is a number from 0 to 59")
		}
	}
	at := fmt.Sprintf(";BYHOUR=%d;BYMINUTE=%d", h, m)
	switch f.Freq {
	case "daily":
		return "FREQ=DAILY" + at, nil
	case "weekly":
		var days []string
		for _, d := range schedDays {
			if slices.Contains(f.Days, d) {
				days = append(days, d)
			}
		}
		if len(days) == 0 {
			return "", errors.New("tick at least one weekday")
		}
		return "FREQ=WEEKLY;BYDAY=" + strings.Join(days, ",") + at, nil
	case "monthly":
		if f.MonthMode == "day" {
			if n, err := strconv.Atoi(f.DayOfMonth); err != nil || n == 0 || n < -1 || n > 31 {
				return "", errors.New("choose the day of the month: 1 to 31, or the last day")
			}
			return "FREQ=MONTHLY;BYMONTHDAY=" + f.DayOfMonth + at, nil
		}
		if _, ok := schedDayTxt[f.MonthDay]; !ok || !slices.ContainsFunc(schedMonths, func(x struct{ Val, Text string }) bool { return x.Val == f.Month }) {
			return "", errors.New("choose which weekday of the month")
		}
		return "FREQ=MONTHLY;BYDAY=" + f.Month + f.MonthDay + at, nil
	case "custom":
		if f.Custom == "" {
			return "", errors.New("write the RRULE")
		}
		return strings.TrimPrefix(f.Custom, "RRULE:"), nil
	}
	return "", errors.New("choose how often the schedule runs")
}

// fillRecurrence sets the builder's fields from a stored RRULE; one the builder can't express goes to the custom box.
func (f *schedForm) fillRecurrence(rrule string) {
	f.Freq, f.Custom = "custom", rrule
	kv := map[string]string{}
	for _, p := range strings.Split(rrule, ";") {
		k, v, ok := strings.Cut(p, "=")
		if !ok {
			return
		}
		kv[k] = v
	}
	h, e1 := strconv.Atoi(kv["BYHOUR"])
	m, e2 := strconv.Atoi(kv["BYMINUTE"])
	if (kv["BYHOUR"] != "" && e1 != nil) || (kv["BYMINUTE"] != "" && e2 != nil) || len(kv) > 4 {
		return
	}
	for k := range kv {
		if k != "FREQ" && k != "BYDAY" && k != "BYMONTHDAY" && k != "BYHOUR" && k != "BYMINUTE" {
			return
		}
	}
	set := func(freq string) { f.Freq, f.Hour, f.Minute = freq, strconv.Itoa(h), strconv.Itoa(m) }
	switch kv["FREQ"] {
	case "DAILY":
		if kv["BYDAY"] == "" {
			set("daily")
		}
	case "WEEKLY":
		var days []string
		for _, d := range strings.Split(kv["BYDAY"], ",") {
			if _, ok := schedDayTxt[d]; !ok {
				return
			}
			days = append(days, d)
		}
		f.Days = days
		set("weekly")
	case "MONTHLY":
		if md := kv["BYMONTHDAY"]; md != "" {
			if n, err := strconv.Atoi(md); kv["BYDAY"] == "" && err == nil && (n >= 1 && n <= 31 || n == -1) {
				f.MonthMode, f.DayOfMonth = "day", md
				set("monthly")
			}
			return // several days, or -2 and further from the end: the custom box
		}
		d := kv["BYDAY"]
		if len(d) < 3 || strings.Contains(d, ",") {
			return
		}
		n, day := d[:len(d)-2], d[len(d)-2:]
		if _, ok := schedDayTxt[day]; !ok || !slices.ContainsFunc(schedMonths, func(x struct{ Val, Text string }) bool { return x.Val == n }) {
			return
		}
		f.MonthMode, f.Month, f.MonthDay = "weekday", n, day
		set("monthly")
	}
}

// ---- the page

type schedStanding struct {
	ID, Label, Why string
	Usable         bool
}

type schedPreview struct {
	RRule, Words string
	Next         []string
	Targets      []string // the devices the schedule plans for now, by name
	Matching     *matchNote
	Approval     approvalNote
}

// matchNote is the snapshot a save would store (the devices the every-device, tag and class parts match now) and, for a
// change, how it differs from the stored one.
type matchNote struct {
	Hosts          []string
	Changed        bool // an edit of a schedule that has a snapshot
	Added, Removed []string
	First          bool // the schedule has no snapshot yet (new, or its rule was devices only)
}

// approvalNote says what happens to the schedule's jobs as far as approval goes, from the task and the devices.
type approvalNote struct {
	Mode            string // none (no approval needed), standing, approval (each run waits for an approval)
	NeedCount, All  int
	Risk            string
	MaxAge          string // how long before its start a job needing approval is created
	WindowsEnforced int    // devices where a change job must fit a maintenance window
	StandingName    string
	StandingID      string
}

type schedPage struct {
	ID, Name string // Name of an existing schedule; "" = new
	Form     schedForm
	Errs     []string
	Notes    []string
	Tasks    []taskOpt
	Devices  []devlist.Device
	Ticked   map[string]bool
	Gone     []string // devices of the stored rule that aren't active any more
	Standing []schedStanding
	Windows  []string
	Validity []struct {
		S    int64
		Text string
	}
	ValidityOdd  int64 // the stored validity when it is none of the choices
	Days         []string
	DayTxt       map[string]string
	Months       []struct{ Val, Text string }
	MonthDays    []struct{ Val, Text string }
	Preview      *schedPreview
	TaskInactive bool
	Fresh        bool // a new, untouched form: the browser's time zone may be filled in
}

// windowIDs lists the maintenance windows of the baseline's classes ("id (class, class)").
func (s *Server) windowIDs(ctx context.Context) []string {
	bl, err := db.CurrentBaseline(ctx, s.DB)
	if err != nil || bl == nil {
		return nil
	}
	by := map[string][]string{}
	for c, cb := range bl.Classes {
		for _, w := range cb.MaintenanceWindows {
			by[w.ID] = append(by[w.ID], c)
		}
	}
	var out []string
	for id := range by {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func (s *Server) schedPage(ctx context.Context, f schedForm, id, name string) *schedPage {
	devs, _ := devlist.List(ctx, s.DB, "active")
	pg := &schedPage{ID: id, Name: name, Form: f, Tasks: s.activeTasks(ctx), Devices: devs, Ticked: map[string]bool{}, Windows: s.windowIDs(ctx),
		Validity: schedValid, Days: schedDays, DayTxt: schedDayTxt, Months: schedMonths, MonthDays: schedDoM}
	for _, d := range f.Devices {
		pg.Ticked[d] = true
	}
	if v, err := strconv.ParseInt(f.Validity, 10, 64); err == nil && !slices.ContainsFunc(schedValid, func(x struct {
		S    int64
		Text string
	}) bool {
		return x.S == v
	}) {
		pg.ValidityOdd = v
	}
	return pg
}

// standingOptions lists the active standing approvals; with a task and devices chosen, the ones that don't cover them
// are marked (and refused on submit).
func (s *Server) standingOptions(ctx context.Context, sc scheduler.Schedule, t *payload.Task, targets []scheduler.Target) []schedStanding {
	var out []schedStanding
	for _, x := range s.activeStanding(ctx) {
		o := schedStanding{ID: x.StandingID, Usable: true, Label: fmt.Sprintf("%s · until %s · %d per device per day", x.Purpose,
			time.Unix(x.ValidUntil, 0).UTC().Format("2006-01-02"), x.MaxPerDay)}
		if t != nil && len(targets) > 0 {
			sc.StandingID = x.StandingID
			if why := scheduler.CheckStanding(ctx, s.DB, sc, t, targets, s.now().Unix()); len(why) > 0 {
				o.Usable, o.Why = false, why[0]
			}
		}
		out = append(out, o)
	}
	return out
}

// ---- reading the form into a schedule

type schedRead struct {
	sc      scheduler.Schedule
	task    *payload.Task
	targets []scheduler.Target
	members []string
	snap    []string // what the rule's every-device, tag and class parts match now: the snapshot a save stores
	errs    []string
}

func splitWords(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' })
}

// read checks the form as far as it can without writing: every problem is listed, not only the first.
func (s *Server) readSched(ctx context.Context, pg *schedPage, f schedForm) *schedRead {
	rd := &schedRead{}
	fail := func(m string, a ...any) { rd.errs = append(rd.errs, fmt.Sprintf(m, a...)) }
	sc := &rd.sc
	sc.Name, sc.TaskDigest, sc.TZ, sc.WindowID, sc.StandingID = f.Name, f.Task, f.TZ, f.Window, f.Standing
	if sc.TZ == "" {
		sc.TZ = s.zone()
	}
	var err error
	if sc.RRule, err = f.rrule(); err != nil {
		fail("%v", err)
	} else if _, err := scheduler.ParseRRule(sc.RRule); err != nil {
		fail("%v", err)
	}
	if _, err := time.LoadLocation(sc.TZ); err != nil {
		fail("time zone %q: not an IANA time zone name (for example Europe/Stockholm)", sc.TZ)
	}
	if sc.ValidityS, err = strconv.ParseInt(f.Validity, 10, 64); err != nil || sc.ValidityS < 60 || sc.ValidityS > 30*86400 {
		fail("the job validity is 60 seconds to 30 days")
	}
	active := slices.IndexFunc(pg.Tasks, func(t taskOpt) bool { return t.Digest == f.Task }) >= 0
	switch {
	case f.Task == "":
		fail("choose a task")
	case !active:
		fail("this task version isn't in the active catalog: choose an active one")
	default:
		if rd.task, err = s.taskOf(ctx, f.Task); err != nil {
			fail("%v", err)
		}
	}
	if rd.task != nil {
		if p, err := jobs.ParseParams(rd.task.Params, params(f.Params)); err != nil {
			fail("%v", err)
		} else if _, err := scheduler.CheckParams(rd.task, p); err != nil {
			fail("%v", err)
		} else {
			sc.Params = p
		}
	}
	rule := settings.Rule{All: f.All, Tags: splitWords(f.Tags), Classes: splitWords(f.Classes)}
	byID := map[string]devlist.Device{}
	for _, d := range pg.Devices {
		byID[d.DeviceID] = d
	}
	for _, id := range f.Devices {
		if _, ok := byID[id]; !ok {
			fail("device %s isn't an active device", id)
			continue
		}
		rule.DeviceIDs = append(rule.DeviceIDs, id)
	}
	sc.Rule = rule
	if !rule.All && len(rule.DeviceIDs)+len(rule.Tags)+len(rule.Classes) == 0 {
		fail("choose the devices: tick some, or use all devices, a tag or a class")
	}
	if len(f.Name) < 1 || len(f.Name) > 64 {
		fail("a name of 1 to 64 characters")
	}
	if f.Window != "" && !slices.Contains(pg.Windows, f.Window) {
		fail("window %s isn't a maintenance window of the baseline", f.Window)
	}
	if len(rd.errs) > 0 {
		return rd
	}
	if rd.members, err = settings.Members(ctx, s.DB, rule); err != nil {
		fail("%v", err)
		return rd
	}
	if rd.snap, err = scheduler.Resolve(ctx, s.DB, rule); err != nil {
		fail("%v", err)
		return rd
	}
	rd.targets = targetsOf(rd.members, pg.Devices)
	if len(rd.members) == 0 {
		rd.errs = append(rd.errs, "no active device matches these targets yet: a schedule needs at least one")
	}
	return rd
}

func targetsOf(ids []string, devs []devlist.Device) []scheduler.Target {
	var out []scheduler.Target
	for _, id := range ids {
		if i := slices.IndexFunc(devs, func(d devlist.Device) bool { return d.DeviceID == id }); i >= 0 {
			out = append(out, scheduler.Target{DeviceID: id, Host: devs[i].Hostname, Classes: devs[i].Classes})
		}
	}
	return out
}

// preview builds the preview: the RRULE and its words, the next five occurrences, and what happens about approval.
func (s *Server) preview(ctx context.Context, rd *schedRead, old *scheduler.Schedule) *schedPreview {
	pv := &schedPreview{RRule: rd.sc.RRule}
	rr, err := scheduler.ParseRRule(rd.sc.RRule)
	if err != nil {
		return nil
	}
	pv.Words = rr.Describe()
	if loc, err := time.LoadLocation(rd.sc.TZ); err == nil {
		now := s.now().Unix()
		for _, o := range rr.Occurrences(loc, now, now+400*86400) {
			if len(pv.Next) == 5 {
				break
			}
			pv.Next = append(pv.Next, time.Unix(o, 0).In(loc).Format("Mon 2006-01-02 15:04 MST"))
		}
	}
	for _, t := range rd.targets {
		pv.Targets = append(pv.Targets, t.Host)
	}
	sort.Strings(pv.Targets)
	if scheduler.RuleBased(rd.sc.Rule) {
		m := &matchNote{Hosts: s.hostNames(ctx, rd.snap), First: true}
		if old != nil && scheduler.RuleBased(old.Rule) {
			m.First, m.Changed = false, true
			for _, id := range rd.snap {
				if !slices.Contains(old.Matched, id) {
					m.Added = append(m.Added, id)
				}
			}
			for _, id := range old.Matched {
				if !slices.Contains(rd.snap, id) {
					m.Removed = append(m.Removed, id)
				}
			}
			m.Added, m.Removed = s.hostNames(ctx, m.Added), s.hostNames(ctx, m.Removed)
		}
		pv.Matching = m
	}
	if rd.task != nil {
		pv.Approval = s.approvalFor(ctx, rd)
	}
	return pv
}

func (s *Server) approvalFor(ctx context.Context, rd *schedRead) approvalNote {
	n := approvalNote{Mode: "none"}
	var maxAge int64
	for _, t := range rd.targets {
		st, _, err := jobs.State(ctx, s.DB, s.InstallationID, t.DeviceID)
		if err != nil {
			continue
		}
		eff, need, code, err := authz.Need(st, rd.sc.TaskDigest)
		if err != nil || code != "" && code != "OK" {
			continue
		}
		n.All++
		n.Risk = string(eff)
		if need == "approval" {
			n.NeedCount++
			if m := st.Policy.ApprovalRules.ApprovalMaxAgeS; m > 0 && (maxAge == 0 || m < maxAge) {
				maxAge = m
			}
		}
		if eff != risk.ReadOnly && baseline.Effective(st.Baseline, st.Classes).EnforceWindows {
			n.WindowsEnforced++
		}
	}
	if maxAge > 0 {
		n.MaxAge = humanDuration(maxAge)
	}
	switch {
	case rd.sc.StandingID != "": // jobs under a standing approval are in standing mode whether or not the task needs an approval
		n.Mode, n.StandingID = "standing", rd.sc.StandingID
		n.StandingName = s.names(ctx).standing(rd.sc.StandingID)
	case n.NeedCount > 0:
		n.Mode = "approval"
	}
	return n
}

// ---- GET /schedules/new, GET /schedules/{id}/edit

func (s *Server) schedNew(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	f := s.defaultSchedForm()
	pg := s.schedPage(ctx, f, "", "")
	pg.Standing = s.standingOptions(ctx, scheduler.Schedule{}, nil, nil)
	pg.Fresh = true
	s.render(w, r, "schedulenew", "New schedule", "schedules", pg)
}

func (s *Server) schedByID(ctx context.Context, id string) (*scheduler.Schedule, error) {
	ss, err := scheduler.List(ctx, s.DB)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(ss, func(x scheduler.Schedule) bool { return x.ID == id })
	if i < 0 {
		return nil, scheduler.ErrNotFound
	}
	return &ss[i], nil
}

func (s *Server) schedEdit(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	sc, err := s.schedByID(ctx, r.PathValue("id"))
	if err != nil {
		s.fail(w, r, http.StatusNotFound, err)
		return
	}
	f := s.defaultSchedForm()
	f.Name, f.Task, f.TZ, f.Window, f.Standing = sc.Name, sc.TaskDigest, sc.TZ, sc.WindowID, sc.StandingID
	f.Validity = strconv.FormatInt(sc.ValidityS, 10)
	f.Devices, f.All = sc.Rule.DeviceIDs, sc.Rule.All
	f.Tags, f.Classes = strings.Join(sc.Rule.Tags, ", "), strings.Join(sc.Rule.Classes, ", ")
	f.fillRecurrence(sc.RRule)
	pg := s.schedPage(ctx, f, sc.ID, sc.Name)
	t, terr := s.taskOf(ctx, sc.TaskDigest)
	if terr == nil {
		pb, _ := json.Marshal(sc.Params)
		lines, bad := paramLines(t.Params, string(pb))
		pg.Form.Params = lines
		for _, b := range bad {
			pg.Notes = append(pg.Notes, fmt.Sprintf("Parameter %s isn't shown: %s.", b.name, b.why))
		}
	}
	if !slices.ContainsFunc(pg.Tasks, func(x taskOpt) bool { return x.Digest == sc.TaskDigest }) {
		pg.TaskInactive, pg.Form.Task = true, ""
		pg.Notes = append(pg.Notes, "Its task version isn't in the active catalog any more. Choose the active version; the parameters are kept, check them against it.")
	}
	for _, id := range sc.Rule.DeviceIDs {
		if !slices.ContainsFunc(pg.Devices, func(d devlist.Device) bool { return d.DeviceID == id }) {
			pg.Gone = append(pg.Gone, s.names(ctx).host(id))
		}
	}
	var targets []scheduler.Target
	if members, err := settings.Members(ctx, s.DB, sc.Rule); err == nil {
		targets = targetsOf(members, pg.Devices)
	}
	pg.Standing = s.standingOptions(ctx, *sc, t, targets)
	s.render(w, r, "schedulenew", "Edit "+sc.Name, "schedules", pg)
}

// ---- POST /schedules/new, POST /schedules/{id}/edit

// schedCreate and schedUpdate hand schedSave the step-up check (the saving itself is guarded; the preview isn't).
func (s *Server) schedCreate(w http.ResponseWriter, r *http.Request) { s.schedSave(w, r, "", s.stepUp) }
func (s *Server) schedUpdate(w http.ResponseWriter, r *http.Request) {
	s.schedSave(w, r, r.PathValue("id"), s.stepUp)
}

func (s *Server) schedSave(w http.ResponseWriter, r *http.Request, id string, step func(http.ResponseWriter, *http.Request, string) bool) {
	ctx := r.Context()
	f := readSchedForm(r)
	name := ""
	if id != "" {
		old, err := s.schedByID(ctx, id)
		if err != nil {
			s.fail(w, r, http.StatusNotFound, err)
			return
		}
		name, f.Name = old.Name, old.Name // the name stays: schedules are keyed by it
	}
	pg := s.schedPage(ctx, f, id, name)
	var old *scheduler.Schedule
	if id != "" {
		old, _ = s.schedByID(ctx, id)
	}
	title := "New schedule"
	if id != "" {
		title = "Edit " + name
	}
	show := func(status int) {
		w.WriteHeader(status)
		s.render(w, r, "schedulenew", title, "schedules", pg)
	}
	rd := s.readSched(ctx, pg, f)
	pg.Standing = s.standingOptions(ctx, rd.sc, rd.task, rd.targets)
	if len(rd.errs) == 0 {
		// A schedule creates jobs on its own, so the person needs run for this task on every device it targets now.
		if !s.canFor(r, rbac.Run, rd.task.TaskID, rd.members) {
			s.fail(w, r, http.StatusForbidden, errors.New("your roles don't let you run this task on these devices, so you can't schedule it on them"))
			return
		}
		if why := scheduler.CheckStanding(ctx, s.DB, rd.sc, rd.task, rd.targets, s.now().Unix()); len(why) > 0 {
			rd.errs = append(rd.errs, why...)
		}
	}
	pg.Errs = rd.errs
	if len(rd.errs) == 0 || rd.task != nil && len(rd.targets) > 0 {
		pg.Preview = s.preview(ctx, rd, old)
	}
	if len(rd.errs) > 0 {
		show(http.StatusBadRequest)
		return
	}
	if r.PostFormValue("action") == "preview" {
		show(http.StatusOK)
		return
	}
	if !step(w, r, "/schedules") {
		return
	}
	var saved *scheduler.Schedule
	var err error
	if id == "" {
		saved, err = scheduler.Create(ctx, s.DB, rd.sc, actor(r))
	} else {
		saved, err = scheduler.Update(ctx, s.DB, id, rd.sc, actor(r))
	}
	switch {
	case errors.Is(err, scheduler.ErrExists):
		pg.Errs = []string{fmt.Sprintf("A schedule named %q exists. Names are unique: choose another, or open that schedule and change it.", f.Name)}
		show(http.StatusConflict)
		return
	case errors.Is(err, scheduler.ErrNotFound):
		s.fail(w, r, http.StatusNotFound, err)
		return
	case err != nil:
		pg.Errs = []string{err.Error()}
		show(http.StatusBadRequest)
		return
	}
	msg := "schedule created"
	if id != "" {
		msg = "schedule saved"
	}
	done(w, r, "/schedules/"+saved.ID, msg)
}

// ---- the schedule page's buttons: enable, disable, delete, plan now

// schedAct loads the schedule of a button's POST and checks the person may run its task on its devices.
func (s *Server) schedAct(w http.ResponseWriter, r *http.Request) (*scheduler.Schedule, bool) {
	ctx := r.Context()
	sc, err := s.schedByID(ctx, r.PathValue("id"))
	if err != nil {
		s.fail(w, r, http.StatusNotFound, err)
		return nil, false
	}
	taskID := ""
	if t, err := s.taskOf(ctx, sc.TaskDigest); err == nil {
		taskID = t.TaskID
	}
	members, _ := scheduler.Planned(ctx, s.DB, *sc) // the devices it plans for: the listed ones and its snapshot
	if !s.canFor(r, rbac.Run, taskID, members) {
		s.fail(w, r, http.StatusForbidden, errors.New("your roles don't cover this schedule's task and devices"))
		return nil, false
	}
	return sc, true
}

func (s *Server) schedEnable(on bool) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		sc, ok := s.schedAct(w, r)
		if !ok || !s.stepUp(w, r, "/schedules/"+r.PathValue("id")) {
			return
		}
		if err := scheduler.SetEnabled(r.Context(), s.DB, sc.ID, on, actor(r)); err != nil {
			s.fail(w, r, http.StatusConflict, err)
			return
		}
		done(w, r, "/schedules/"+sc.ID, map[bool]string{true: "schedule enabled", false: "schedule disabled: it creates no jobs until it is enabled"}[on])
	}
}

func (s *Server) schedDeleteConfirm(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	v, err := s.views().ScheduleShow(ctx, r.PathValue("id"))
	if err != nil {
		s.fail(w, r, http.StatusNotFound, err)
		return
	}
	var open int
	s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM jobs WHERE origin = 'schedule' AND origin_ref LIKE ? AND state IN
		('queued', 'awaiting_approval', 'ready', 'delivered')`, "schedule:"+v.ScheduleID+":%").Scan(&open)
	s.render(w, r, "scheduledelete", "Delete "+v.Name, "schedules", map[string]any{"V": v, "Open": open, "TaskName": s.taskName(ctx, v.TaskDigest).Name})
}

func (s *Server) schedDelete(w http.ResponseWriter, r *http.Request) {
	sc, ok := s.schedAct(w, r)
	if !ok || !s.stepUp(w, r, "/schedules/"+sc.ID) {
		return
	}
	if err := scheduler.Delete(r.Context(), s.DB, sc.Name, actor(r)); err != nil {
		s.fail(w, r, http.StatusConflict, err)
		return
	}
	done(w, r, "/schedules", "schedule deleted; the jobs it created stay")
}

func (s *Server) schedRun(w http.ResponseWriter, r *http.Request) {
	if s.Signer == nil {
		s.fail(w, r, http.StatusServiceUnavailable, errors.New("this server process has no job key (config keys.job)"))
		return
	}
	sc, ok := s.schedAct(w, r)
	if !ok || !s.stepUp(w, r, "/schedules/"+sc.ID) {
		return
	}
	if !sc.Enabled {
		s.fail(w, r, http.StatusConflict, errors.New("this schedule is disabled: enable it first"))
		return
	}
	e := &scheduler.Engine{DB: s.DB, Creator: &jobs.Creator{DB: s.DB, Signer: s.Signer, InstallationID: s.InstallationID, Now: s.now}, Now: s.now, Log: s.Log}
	n, problems, err := e.RunNow(r.Context(), sc.ID, actor(r))
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	msg := fmt.Sprintf("planned now: %d job(s) created", n)
	if n == 0 {
		msg = "planned now: no job created (no occurrence is due or within the devices' advance horizon)"
	}
	if problems != "" {
		msg += "; problems are listed below"
	}
	done(w, r, "/schedules/"+sc.ID, msg)
}

// hostNames writes device IDs as host names (the ID where the name isn't known), sorted.
func (s *Server) hostNames(ctx context.Context, ids []string) []string {
	n := s.names(ctx)
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		h := n.host(id)
		if h == "" {
			h = id
		}
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// ---- Update tag/class matching: GET /schedules/{id}/rematch (the review), POST (confirm)
//
// A schedule's every-device, tag and class targets are a snapshot (scheduler.Schedule.Matched). The review lists the
// devices an update would add and remove; the confirm POST resolves the rule again, stores the result and audits it
// (schedule.rematch). Permission as for an edit: manage-devices for the route, run for the task on every device of the
// new list (the ones listed in the rule too), a step-up; and a standing approval of the schedule has to cover the
// devices that would be added, as it must when the schedule is saved.

type rematchDev struct{ ID, Host, OS string }

type rematchPage struct {
	V                 *schedView
	Added, Removed    []rematchDev
	Kept              int
	Total             int // the size of the new snapshot
	Errs              []string
	MatchedBy, TaskNm string
	Changed           bool
}

type schedView = opsview.ScheduleDetail

// rematchPrepare loads the schedule and works out the update; it refuses (and answers) when the schedule has no rule
// to match, or the person may not run its task on the devices of the new list.
func (s *Server) rematchPrepare(w http.ResponseWriter, r *http.Request) (*scheduler.Schedule, *rematchPage, bool) {
	ctx := r.Context()
	sc, err := s.schedByID(ctx, r.PathValue("id"))
	if err != nil {
		s.fail(w, r, http.StatusNotFound, err)
		return nil, nil, false
	}
	if !scheduler.RuleBased(sc.Rule) {
		s.fail(w, r, http.StatusConflict, scheduler.ErrNoRuleTargets)
		return nil, nil, false
	}
	now, err := scheduler.Resolve(ctx, s.DB, sc.Rule)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return nil, nil, false
	}
	added, removed, _ := scheduler.Diff(ctx, s.DB, *sc)
	task, terr := s.taskOf(ctx, sc.TaskDigest)
	taskID := ""
	if terr == nil {
		taskID = task.TaskID
	}
	next := slices.Concat(sc.Rule.DeviceIDs, now)
	if !s.canFor(r, rbac.Run, taskID, next) {
		s.fail(w, r, http.StatusForbidden, errors.New("your roles don't let you run this schedule's task on the devices it would have after the update, so you can't update its matching"))
		return nil, nil, false
	}
	devs, _ := devlist.List(ctx, s.DB, "active")
	row := func(id string) rematchDev {
		d := rematchDev{ID: id, Host: s.names(ctx).host(id)}
		if i := slices.IndexFunc(devs, func(x devlist.Device) bool { return x.DeviceID == id }); i >= 0 {
			d.Host, d.OS = devs[i].Hostname, devs[i].OSFamily
		}
		if d.Host == "" {
			d.Host = id
		}
		return d
	}
	pg := &rematchPage{Total: len(now), Kept: len(now) - len(added), Changed: len(added)+len(removed) > 0}
	for _, id := range added {
		pg.Added = append(pg.Added, row(id))
	}
	for _, id := range removed {
		pg.Removed = append(pg.Removed, row(id))
	}
	byHost := func(x []rematchDev) { sort.Slice(x, func(i, j int) bool { return x[i].Host < x[j].Host }) }
	byHost(pg.Added)
	byHost(pg.Removed)
	if terr == nil && len(added) > 0 {
		pg.Errs = scheduler.CheckStanding(ctx, s.DB, *sc, task, targetsOf(slices.Concat(sc.Rule.DeviceIDs, now), devs), s.now().Unix())
	}
	return sc, pg, true
}

func (s *Server) schedRematchReview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	sc, pg, ok := s.rematchPrepare(w, r)
	if !ok {
		return
	}
	v, err := s.views().ScheduleShow(ctx, sc.ID)
	if err != nil {
		s.fail(w, r, http.StatusNotFound, err)
		return
	}
	pg.V = v
	pg.MatchedBy, _ = s.names(ctx).actor(v.MatchedBy)
	pg.TaskNm = s.taskName(ctx, v.TaskDigest).Name
	s.render(w, r, "schedulerematch", "Update matching of "+sc.Name, "schedules", pg)
}

func (s *Server) schedRematch(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	sc, pg, ok := s.rematchPrepare(w, r)
	if !ok {
		return
	}
	if len(pg.Errs) > 0 {
		s.fail(w, r, http.StatusConflict, errors.New("not updated: "+strings.Join(pg.Errs, "; ")))
		return
	}
	if !s.stepUp(w, r, "/schedules/"+sc.ID) {
		return
	}
	added, removed, err := scheduler.Rematch(ctx, s.DB, sc.ID, actor(r))
	switch {
	case errors.Is(err, scheduler.ErrNotFound):
		s.fail(w, r, http.StatusNotFound, err)
		return
	case errors.Is(err, scheduler.ErrNoRuleTargets):
		s.fail(w, r, http.StatusConflict, err)
		return
	case err != nil:
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	done(w, r, "/schedules/"+sc.ID, fmt.Sprintf("matching updated: %d device(s) added, %d removed", len(added), len(removed)))
}
