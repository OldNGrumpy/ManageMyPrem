// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"mmp/server/internal/notify"
)

// The Notifications page (docs/notifications.md): who gets which alerts by e-mail, a test mail, and the outbox.
// The mail server is in the server config and only shown here. Every route needs manage-devices, like the other
// settings pages; the package notify writes the audit rows.

// alertKinds are the kinds of alert MMP raises, offered as the filter of a recipient. A recipient with no kind
// ticked gets every kind, including kinds added later.
var alertKinds = []string{
	"approver_key_clone_suspected", "client_update_failed", "enrollment_failures", "job_rejected_by_device", "logs_dropped",
	"missing_critical", notify.AlertNotifyFailed, "reboot_failed", "reboot_outstanding", "recovery_checkpoint_refused",
	"result_job_mismatch", "revocation_fork", "rollout_stopped", "scan_too_old", "schedule_task_inactive",
	"settings_out_of_baseline", "standing_expired", "standing_expiring", "standing_handover_blocked", "update_server_unavailable",
}

type kindOpt struct {
	Kind string
	On   bool
}

type recipientView struct {
	notify.Recipient
	KindsText string
	Options   []kindOpt
	ByName    string
	At        int64
}

type mailView struct {
	notify.Mail
	StateText, Tone string
	Next, Sent, At  int64
}

// kindOptions lists the known kinds, plus any kind the recipient has that isn't known (set with mmp-admin), ticked
// as stored.
func kindOptions(have []string) []kindOpt {
	all := slices.Clone(alertKinds)
	for _, k := range have {
		if !slices.Contains(all, k) {
			all = append(all, k)
		}
	}
	slices.Sort(all)
	out := make([]kindOpt, len(all))
	for i, k := range all {
		out[i] = kindOpt{k, slices.Contains(have, k)}
	}
	return out
}

// notifyForm is what the add form shows again after a refused submit.
type notifyForm struct {
	Address, MinSeverity, Note string
	Kinds                      []string
	Summary                    bool
	Schedule                   *notify.Schedule // the schedule form as submitted, when it was refused
}

// summaryView is the Patch summary section: the schedule, when the next mail goes out and who gets it.
type summaryView struct {
	notify.Schedule
	Modes, Weekdays []string
	Next            string // "Monday 2026-12-14 07:00 Europe/Stockholm (06:00 UTC)"; "" when off
	Last            string
	Recipients      int // enabled recipients with the tick
}

func (s *Server) summaryView(r *http.Request, form notifyForm, rs []notify.Recipient) (summaryView, error) {
	ctx := r.Context()
	sc, err := notify.GetSchedule(ctx, s.DB)
	if err != nil {
		return summaryView{}, err
	}
	v := summaryView{Schedule: sc, Modes: notify.Modes, Weekdays: notify.Weekdays}
	now := s.now().UTC()
	if next, ok := sc.Next(now); ok {
		loc, _ := time.LoadLocation(sc.Zone)
		v.Next = next.In(loc).Format("Monday 2006-01-02 15:04") + " " + sc.Zone + " (" + next.Format("15:04") + " UTC)"
	}
	if last, known, err := notify.LastSlot(ctx, s.DB); err == nil && known && !last.IsZero() {
		v.Last = last.Format("2006-01-02 15:04 UTC")
	}
	for _, x := range rs {
		if x.Enabled && x.Summary {
			v.Recipients++
		}
	}
	if form.Schedule != nil {
		v.Schedule = *form.Schedule
	}
	return v, nil
}

func (s *Server) notifyPage(w http.ResponseWriter, r *http.Request, status int, msg string, form notifyForm) {
	ctx := r.Context()
	rs, err := notify.ListRecipients(ctx, s.DB)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	mails, err := notify.ListOutbox(ctx, s.DB, "", 50)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	names := s.userNames(ctx)
	recips := make([]recipientView, len(rs))
	for i, x := range rs {
		v := recipientView{Recipient: x, KindsText: strings.Join(x.Kinds, ", "), Options: kindOptions(x.Kinds), At: x.UpdatedAt.Unix(), ByName: x.UpdatedBy}
		if n := names[x.UpdatedBy]; n != "" {
			v.ByName = n
		}
		recips[i] = v
	}
	out := make([]mailView, len(mails))
	for i, m := range mails {
		v := mailView{Mail: m, At: m.CreatedAt.Unix(), StateText: "Queued", Tone: "info"}
		switch m.State {
		case notify.StateSent:
			v.StateText, v.Tone = "Sent", "ok"
		case notify.StateFailed:
			v.StateText, v.Tone = "Failed", "bad"
		}
		if m.NextAttemptAt != nil {
			v.Next = m.NextAttemptAt.Unix()
		}
		if m.SentAt != nil {
			v.Sent = m.SentAt.Unix()
		}
		out[i] = v
	}
	if form.MinSeverity == "" {
		form.MinSeverity = "warning"
	}
	sv, err := s.summaryView(r, form, rs)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	if status != http.StatusOK {
		w.WriteHeader(status)
	}
	s.render(w, r, "notifications", "Notifications", "notifications", map[string]any{
		"Status": s.Notify.Status(), "Recipients": recips, "Mails": out, "Severities": notify.Severities, "Form": form,
		"FormKinds": kindOptions(form.Kinds), "Problem": msg, "Summary": sv,
	})
}

func (s *Server) notifications(w http.ResponseWriter, r *http.Request) {
	s.notifyPage(w, r, http.StatusOK, "", notifyForm{})
}

// notifyRefuse answers a refused change: the safe errors of package notify are shown on the page, others fail.
func (s *Server) notifyRefuse(w http.ResponseWriter, r *http.Request, err error, form notifyForm) {
	for _, safe := range []error{notify.ErrSeverity, notify.ErrKind, notify.ErrNote, notify.ErrDuplicate, notify.ErrAddress,
		notify.ErrMode, notify.ErrWeekday, notify.ErrHour, notify.ErrZone} {
		if errors.Is(err, safe) {
			s.notifyPage(w, r, http.StatusBadRequest, strings.TrimPrefix(err.Error(), "notify: "), form)
			return
		}
	}
	if errors.Is(err, notify.ErrNoRecip) {
		s.fail(w, r, http.StatusNotFound, errors.New("no such recipient"))
		return
	}
	s.fail(w, r, http.StatusInternalServerError, err)
}

func (s *Server) notifyAdd(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	in := notify.RecipientInput{Address: strings.TrimSpace(r.PostForm.Get("address")), MinSeverity: r.PostForm.Get("min_severity"),
		Kinds: r.PostForm["kind"], Note: r.PostForm.Get("note"), Summary: r.PostForm.Get("summary") != ""}
	if _, err := notify.AddRecipient(r.Context(), s.DB, actor(r), in); err != nil {
		s.notifyRefuse(w, r, err, notifyForm{Address: in.Address, MinSeverity: in.MinSeverity, Note: in.Note, Kinds: in.Kinds, Summary: in.Summary})
		return
	}
	done(w, r, "/notifications", in.Address+" added as a recipient")
}

func (s *Server) notifyUpdate(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, errors.New("no such recipient"))
		return
	}
	r.ParseForm()
	in := notify.RecipientInput{MinSeverity: r.PostForm.Get("min_severity"), Kinds: r.PostForm["kind"], Note: r.PostForm.Get("note"), Summary: r.PostForm.Get("summary") != ""}
	if err := notify.UpdateRecipient(r.Context(), s.DB, actor(r), id, in); err != nil {
		s.notifyRefuse(w, r, err, notifyForm{})
		return
	}
	done(w, r, "/notifications", "Recipient updated")
}

func (s *Server) notifyEnable(enable bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			s.fail(w, r, http.StatusBadRequest, errors.New("no such recipient"))
			return
		}
		if err := notify.SetRecipientEnabled(r.Context(), s.DB, actor(r), id, enable); err != nil {
			s.notifyRefuse(w, r, err, notifyForm{})
			return
		}
		msg := "Recipient disabled: no more mail goes to it"
		if enable {
			msg = "Recipient enabled"
		}
		done(w, r, "/notifications", msg)
	}
}

// notifyTest sends a test mail now and shows the result (success or the safe error text) as the flash message.
func (s *Server) notifyTest(w http.ResponseWriter, r *http.Request) {
	to := strings.TrimSpace(r.PostFormValue("to"))
	var err error
	if s.Notify == nil {
		_, err = notify.ValidAddress(to)
		if err == nil {
			err = &notify.Error{Code: notify.CodeNotConfigured, Text: "notify.smtp is not configured in the server config", Permanent: true}
		}
	} else {
		err = s.Notify.SendTest(r.Context(), actor(r), to)
	}
	if err != nil {
		var ne *notify.Error
		if errors.As(err, &ne) || errors.Is(err, notify.ErrAddress) {
			done(w, r, "/notifications", "Test mail to "+to+" failed: "+strings.TrimPrefix(err.Error(), "notify: "))
			return
		}
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	done(w, r, "/notifications", "Test mail sent to "+to)
}

// notifySummary saves the patch-summary schedule.
func (s *Server) notifySummary(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	hour, err := strconv.Atoi(strings.TrimSpace(r.PostForm.Get("hour")))
	if err != nil {
		hour = -1
	}
	sc := notify.Schedule{Mode: r.PostForm.Get("mode"), Weekday: r.PostForm.Get("weekday"), Hour: hour, Zone: r.PostForm.Get("zone")}
	if err := notify.SetSchedule(r.Context(), s.DB, actor(r), s.now().UTC(), sc); err != nil {
		s.notifyRefuse(w, r, err, notifyForm{Schedule: &sc})
		return
	}
	done(w, r, "/notifications", "Patch summary schedule saved")
}

// notifySummarySend queues a summary now for every enabled recipient with the tick; the worker sends it within a minute.
func (s *Server) notifySummarySend(w http.ResponseWriter, r *http.Request) {
	if s.Notify == nil {
		done(w, r, "/notifications", "The mail server is not configured: no summary was queued")
		return
	}
	n, err := s.Notify.SendSummary(r.Context(), actor(r), "")
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	if n == 0 {
		done(w, r, "/notifications", "No recipient has the patch summary ticked: nothing was queued")
		return
	}
	done(w, r, "/notifications", "Patch summary queued for "+strconv.Itoa(n)+" recipient(s); it goes out within a minute")
}

func init() {
	// dict2 hands the severity select its list and the selected value.
	funcs["dict2"] = func(list []string, sel string) map[string]any { return map[string]any{"List": list, "Sel": sel} }
}
