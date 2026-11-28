// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package adminapi

import (
	"database/sql"
	"encoding/json"
	"net/http"

	"mmp/server/internal/authn"
	"mmp/server/internal/db"
	"mmp/server/internal/settings"
)

// Groups and effective settings (LLD Server 12.1 groups, 6.2; static groups, slice 9a). Managers only. A change is
// signed into each device's SETTINGS by the worker's settings role within 30 s.

func (s *Server) groups(w http.ResponseWriter, r *http.Request, se *authn.Session) {
	if !s.manager(w, r, se) {
		return
	}
	gs, err := settings.Groups(r.Context(), s.DB)
	if err != nil {
		s.fail(w, err)
		return
	}
	if gs == nil {
		gs = []settings.Group{}
	}
	writeJSON(w, http.StatusOK, gs)
}

func (s *Server) groupPut(w http.ResponseWriter, r *http.Request, se *authn.Session) {
	if !s.manager(w, r, se) {
		return
	}
	var req struct {
		Priority int             `json:"priority"`
		Rule     settings.Rule   `json:"rule"`
		Settings settings.Values `json:"settings"`
	}
	if err := readJSON(r, &req); err != nil || req.Priority == 0 {
		writeErr(w, http.StatusBadRequest, "E_REQUEST", "want {priority (non-zero), rule, settings}")
		return
	}
	if err := db.Tx(r.Context(), s.DB, func(tx *sql.Tx) error {
		return settings.Put(r.Context(), tx, r.PathValue("name"), req.Priority, req.Rule, req.Settings, "user:"+se.UserID)
	}); err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"name": r.PathValue("name")})
}

func (s *Server) groupDelete(w http.ResponseWriter, r *http.Request, se *authn.Session) {
	if !s.manager(w, r, se) {
		return
	}
	var ok bool
	if err := db.Tx(r.Context(), s.DB, func(tx *sql.Tx) (err error) { ok, err = settings.Delete(r.Context(), tx, r.PathValue("name")); return }); err != nil {
		s.fail(w, err)
		return
	}
	if !ok {
		writeErr(w, http.StatusNotFound, "E_NOT_FOUND", "no such group")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) deviceSettings(w http.ResponseWriter, r *http.Request, se *authn.Session) {
	if !s.manager(w, r, se) {
		return
	}
	dev := r.PathValue("id")
	v, env, src, err := settings.Latest(r.Context(), s.DB, dev)
	if err != nil {
		s.fail(w, err)
		return
	}
	out := map[string]any{"settings_version": v}
	if v > 0 {
		var p map[string]any
		db.PayloadOf(env, &p)
		out["signed"], out["sources"] = p, json.RawMessage(src)
	}
	if c, err := settings.Compile(r.Context(), s.DB, dev); err == nil {
		out["compiled"], out["compiled_sources"] = c.Settings, c.Sources
	} else {
		out["compile_error"] = err.Error()
	}
	writeJSON(w, http.StatusOK, out)
}
