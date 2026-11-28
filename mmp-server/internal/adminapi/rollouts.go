// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package adminapi

import (
	"context"
	"net/http"

	"mmp/common/payload"
	"mmp/server/internal/authn"
	"mmp/server/internal/db"
	"mmp/server/internal/rbac"
	"mmp/server/internal/rollout"
)

// The rollout endpoints (LLD Server 12.1 rollouts: CRUD, pause/resume/abort; 9.2). Creating, pausing, resuming and
// aborting need the run action on the rollout's task for every target device (8.2); reading needs run on any.

func (s *Server) allowed(w http.ResponseWriter, r *http.Request, se *authn.Session, taskID string, devices []string) bool {
	ok, why, err := rbac.AllowedAt(r.Context(), s.DB, se.AuthLevel, se.UserID, rbac.Run, taskID, devices)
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

func taskIDOf(ctx context.Context, q db.Querier, digest string) (string, error) {
	var env []byte
	if err := q.QueryRowContext(ctx, "SELECT envelope FROM catalog_items WHERE digest = ? AND kind = 'TASK'", digest).Scan(&env); err != nil {
		return "", db.ErrNotFound
	}
	var t payload.Task
	if err := db.PayloadOf(env, &t); err != nil {
		return "", err
	}
	return t.TaskID, nil
}

func (s *Server) rollouts(w http.ResponseWriter, r *http.Request, se *authn.Session) {
	if !s.allowed(w, r, se, "", nil) {
		return
	}
	l, err := rollout.List(r.Context(), s.DB)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, l)
}

func (s *Server) rolloutShow(w http.ResponseWriter, r *http.Request, se *authn.Session) {
	if !s.allowed(w, r, se, "", nil) {
		return
	}
	v, err := rollout.Show(r.Context(), s.DB, r.PathValue("id"))
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

type rolloutCreateReq struct {
	Name          string         `json:"name"`
	TaskDigest    string         `json:"task_digest"`
	Params        map[string]any `json:"params"`
	DeviceIDs     []string       `json:"device_ids"`
	Policy        rollout.Policy `json:"policy"`
	Authorization string         `json:"authorization"`
	StandingID    string         `json:"standing_id,omitempty"`
}

func (s *Server) rolloutCreate(w http.ResponseWriter, r *http.Request, se *authn.Session) {
	var req rolloutCreateReq
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "E_REQUEST", err.Error())
		return
	}
	taskID, err := taskIDOf(r.Context(), s.DB, req.TaskDigest)
	if err != nil {
		s.fail(w, err)
		return
	}
	if !s.allowed(w, r, se, taskID, req.DeviceIDs) {
		return
	}
	id, err := s.Rollouts.Create(r.Context(), rollout.CreateRequest{Name: req.Name, TaskDigest: req.TaskDigest, Params: req.Params,
		DeviceIDs: req.DeviceIDs, Policy: req.Policy, Auth: req.Authorization, StandingID: req.StandingID, CreatedBy: "user:" + se.UserID})
	if err != nil {
		s.fail(w, err)
		return
	}
	v, err := rollout.Show(r.Context(), s.DB, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, v)
}

func (s *Server) rolloutAction(w http.ResponseWriter, r *http.Request, se *authn.Session) {
	id := r.PathValue("id")
	v, err := rollout.Show(r.Context(), s.DB, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	var devs []string
	for _, d := range v.Devices {
		devs = append(devs, d.DeviceID)
	}
	if !s.allowed(w, r, se, v.TaskID, devs) {
		return
	}
	actor := "user:" + se.UserID
	switch r.PathValue("action") {
	case "pause":
		err = s.Rollouts.Pause(r.Context(), id, actor)
	case "resume":
		err = s.Rollouts.Resume(r.Context(), id, actor)
	case "abort":
		err = s.Rollouts.Abort(r.Context(), id, actor)
	default:
		writeErr(w, http.StatusNotFound, "E_NOT_FOUND", "action is pause, resume or abort")
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	if v, err = rollout.Show(r.Context(), s.DB, id); err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}
