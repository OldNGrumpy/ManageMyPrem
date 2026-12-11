// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"mmp/common/refusal"
	"mmp/server/internal/standingstore"
	"mmp/server/internal/standingwatch"
)

// Renew on a standing approval's page (docs/standing-renewal.md). The GUI has no form to create a standing approval
// (mmp-admin standing create does), so Renew uses the permission that guards the other server-wide settings,
// manage-devices, with a step-up (a sign-in within 5 minutes): it only makes the replacement for approvers to sign,
// from the old approval's own scope and for the old approval's length (at most the 90 days a standing approval may last). The
// signing stays with the approvers (mmp-approve, or the Approvals page when the POLICY allows browser approvals).
// The step-up page keeps the form and finishes it from /resume.

// standingRenew creates the renewal of the approval in the path; days (optional) is its length.
func (s *Server) standingRenew(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	back := "/standing/" + id
	if !s.stepUp(w, r, back) {
		return
	}
	var days int64
	if raw := strings.TrimSpace(r.PostFormValue("days")); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n < 1 || n > standingstore.MaxValidDays {
			s.fail(w, r, http.StatusBadRequest, fmt.Errorf("enter the number of days as a whole number from 1 to %d", standingstore.MaxValidDays))
			return
		}
		days = n
	}
	st := &standingstore.Store{DB: s.DB, InstallationID: s.InstallationID, Now: s.Now}
	nr, warnings, err := st.Renew(r.Context(), id, actor(r), days)
	var exists *standingstore.RenewalExistsError
	var refused *standingstore.RefusedError
	switch {
	case errors.Is(err, standingstore.ErrNotFound):
		s.fail(w, r, http.StatusNotFound, err)
		return
	case errors.As(err, &exists), errors.Is(err, standingstore.ErrNotRenewable):
		s.fail(w, r, http.StatusConflict, err)
		return
	case errors.As(err, &refused):
		code := http.StatusBadRequest
		if refused.Code == refusal.Baseline || refused.Code == refusal.TaskUnknown {
			code = http.StatusConflict // the catalog or baseline changed since the old approval was made
		}
		s.fail(w, r, code, err)
		return
	case err != nil:
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	msg := fmt.Sprintf("Renewal created, valid %s to %s UTC: it waits for an approver's signature", time.Unix(nr.SA.ValidFrom, 0).UTC().Format("2006-01-02 15:04"), time.Unix(nr.SA.ValidUntil, 0).UTC().Format("2006-01-02 15:04"))
	if len(warnings) > 0 {
		msg += " (" + strings.Join(warnings, "; ") + ")"
	}
	done(w, r, "/standing/"+nr.StandingID, msg)
}

// optionStandingWarn sets standing_warn_days (manage-devices; audited by standingwatch as option.set).
func (s *Server) optionStandingWarn(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.ParseInt(strings.TrimSpace(r.PostFormValue("days")), 10, 64)
	if err != nil || n < standingwatch.MinWarnDays || n > standingwatch.MaxWarnDays {
		s.fail(w, r, http.StatusBadRequest, fmt.Errorf("enter the number of days as a whole number from %d to %d", standingwatch.MinWarnDays, standingwatch.MaxWarnDays))
		return
	}
	if err := standingwatch.SetWarnDays(r.Context(), s.DB, actor(r), n); err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	done(w, r, "/standing", fmt.Sprintf("Standing approvals now raise a warning %d days before they expire", n))
}

// expiringStanding is the number of active standing approvals that end within the warning window and have no active
// renewal (the Overview's "Waiting for someone").
func (s *Server) expiringStanding(ctx context.Context) int {
	rs, err := s.views().Standing(ctx, "active")
	if err != nil {
		return 0
	}
	n := 0
	for _, x := range rs {
		if x.Expiring {
			n++
		}
	}
	return n
}
