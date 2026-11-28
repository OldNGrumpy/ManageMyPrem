// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package adminapi

import (
	"errors"
	"net/http"
	"time"

	"mmp/server/internal/authn"
	"mmp/server/internal/opsview"
	"mmp/server/internal/standingstore"
)

// The standing approval and schedule views (N298), the same as mmp-admin standing/schedule list and show.
//
//	GET /admin/v1/standing-approvals[?state=pending|active|not_yet_valid|expired|revoked]
//	GET /admin/v1/standing-approvals/{id}
//	GET /admin/v1/schedules
//	GET /admin/v1/schedules/{id or name}

func (s *Server) views() *opsview.Views { return &opsview.Views{DB: s.DB, Now: time.Now} }

func (s *Server) standingList(w http.ResponseWriter, r *http.Request, se *authn.Session) {
	if !s.allowed(w, r, se, "", nil) {
		return
	}
	l, err := s.views().Standing(r.Context(), r.URL.Query().Get("state"))
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, l)
}

func (s *Server) standingShow(w http.ResponseWriter, r *http.Request, se *authn.Session) {
	if !s.allowed(w, r, se, "", nil) {
		return
	}
	v, err := s.views().StandingShow(r.Context(), r.PathValue("id"))
	if errors.Is(err, standingstore.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "E_NOT_FOUND", "no such standing approval")
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) scheduleList(w http.ResponseWriter, r *http.Request, se *authn.Session) {
	if !s.allowed(w, r, se, "", nil) {
		return
	}
	l, err := s.views().Schedules(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, l)
}

func (s *Server) scheduleShow(w http.ResponseWriter, r *http.Request, se *authn.Session) {
	if !s.allowed(w, r, se, "", nil) {
		return
	}
	v, err := s.views().ScheduleShow(r.Context(), r.PathValue("id"))
	if errors.Is(err, opsview.ErrNoSchedule) {
		writeErr(w, http.StatusNotFound, "E_NOT_FOUND", "no such schedule")
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}
