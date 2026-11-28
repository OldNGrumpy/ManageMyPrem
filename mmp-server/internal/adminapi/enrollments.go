// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package adminapi

import (
	"errors"
	"io"
	"net/http"
	"time"

	"mmp/server/internal/authn"
	"mmp/server/internal/rbac"
)

// Enrollment tokens and the pending view (LLD Server 5.1, 12.1), permission manage-devices (8.2).

func (s *Server) manager(w http.ResponseWriter, r *http.Request, se *authn.Session) bool {
	ok, why, err := rbac.AllowedAt(r.Context(), s.DB, se.AuthLevel, se.UserID, rbac.ManageDevices, "", nil)
	if err != nil {
		s.fail(w, err)
		return false
	}
	if !ok {
		writeErr(w, http.StatusForbidden, "E_FORBIDDEN", why)
		return false
	}
	return true
}

func (s *Server) tokenCreate(w http.ResponseWriter, r *http.Request, se *authn.Session) {
	if !s.manager(w, r, se) {
		return
	}
	var req struct {
		ExpiresS int64    `json:"expires_s"`
		Classes  []string `json:"classes"`
		Note     string   `json:"note"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "E_REQUEST", err.Error())
		return
	}
	tok, t, err := s.Enroll.CreateToken(r.Context(), "user:"+se.UserID, time.Duration(req.ExpiresS)*time.Second, req.Classes, req.Note)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"token": tok, "token_hash": t.Hash, "expires_at": t.ExpiresAt})
}

func (s *Server) tokenList(w http.ResponseWriter, r *http.Request, se *authn.Session) {
	if !s.manager(w, r, se) {
		return
	}
	l, err := s.Enroll.ListTokens(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, l)
}

func (s *Server) tokenRevoke(w http.ResponseWriter, r *http.Request, se *authn.Session) {
	if !s.manager(w, r, se) {
		return
	}
	h, err := s.Enroll.RevokeToken(r.Context(), r.PathValue("hash"), "user:"+se.UserID)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"token_hash": h, "state": "revoked"})
}

func (s *Server) enrollList(w http.ResponseWriter, r *http.Request, se *authn.Session) {
	if !s.manager(w, r, se) {
		return
	}
	st := r.URL.Query().Get("state")
	if st == "" {
		st = "pending"
	} else if st == "all" {
		st = ""
	}
	l, err := s.Enroll.List(r.Context(), st)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, l)
}

func (s *Server) enrollDecide(w http.ResponseWriter, r *http.Request, se *authn.Session) {
	if !s.manager(w, r, se) {
		return
	}
	id, actor := r.PathValue("id"), "user:"+se.UserID
	switch r.PathValue("action") {
	case "approve":
		var req struct {
			Classes []string `json:"classes"`
		}
		if err := readJSON(r, &req); err != nil && !errors.Is(err, io.EOF) { // an empty body: the token's classes
			writeErr(w, http.StatusBadRequest, "E_REQUEST", err.Error())
			return
		}
		a, err := s.Enroll.Approve(r.Context(), id, req.Classes, actor)
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, a)
	case "reject":
		if err := s.Enroll.Reject(r.Context(), id, actor); err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"enrollment_id": id, "state": "rejected"})
	default:
		writeErr(w, http.StatusNotFound, "E_NOT_FOUND", "action is approve or reject")
	}
}
