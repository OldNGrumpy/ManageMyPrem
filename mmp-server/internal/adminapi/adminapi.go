// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package adminapi is the admin API (/admin/v1 on :9443, LLD Server 8, 12.1), the part slice 2b needs:
// WebAuthn sign-in with a short-lived bearer session (mmp-approve), approver credential registration, the pending
// approval requests with their bundles, and the submission of APPROVAL and DEVICE_RECORD signatures. JSON, strict
// parsing, TLS 1.2+ with the server certificate. The GUI, cookies with CSRF, TOTP, OIDC and the other resources
// come later.
//
//	POST /admin/v1/auth/webauthn/login/begin    {"user"}                       → nonce, rp_id, credential IDs
//	POST /admin/v1/auth/webauthn/login/finish   {"challenge_id","client","assertion"} → session (bearer, 15 min)
//	GET  /admin/v1/session                      session info (step-up state)
//	POST /admin/v1/session/logout
//	POST /admin/v1/users/{id|me}/credentials/begin  {"purpose","registration_code"?}  → creation options
//	POST /admin/v1/users/{id|me}/credentials/finish {"challenge_id","registration_code"?,"credential"}
//	GET  /admin/v1/users/{id|me}/credentials
//	GET  /admin/v1/approval-requests            pending requests (permission approve)
//	GET  /admin/v1/approval-requests/{id}       request bundle
//	POST /admin/v1/approvals                    an APPROVAL or DEVICE_RECORD envelope
//	GET  /admin/v1/standing-approvals[?state=]  standing approvals (N298; ops.go)
//	GET  /admin/v1/standing-approvals/{id}      one, with signatures, users, recent jobs, usage
//	GET  /admin/v1/schedules                    schedules with next occurrence, last job, problems
//	GET  /admin/v1/schedules/{id|name}          one, with last problems, next five occurrences, its jobs
package adminapi

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"mmp/common/refusal"
	"mmp/server/internal/approvals"
	"mmp/server/internal/authn"
	"mmp/server/internal/config"
	"mmp/server/internal/db"
	"mmp/server/internal/enroll"
	"mmp/server/internal/keys"
	"mmp/server/internal/publish"
	"mmp/server/internal/rbac"
	"mmp/server/internal/rollout"
)

// Server is the admin API.
type Server struct {
	DB        *sql.DB
	Auth      *authn.Service
	Approvals *approvals.Service
	Rollouts  *rollout.Engine // no Creator: the worker plans ring jobs (9.2)
	Enroll    *enroll.Service // tokens and decisions; no CA needed here (5.1)
	Log       *log.Logger
	// GUI, when set, serves everything outside /admin/v1 on the same listener (12.2, package gui).
	GUI http.Handler
	// Signer is the job key, for CANCEL envelopes (N301); nil: job and batch cancel answer 503.
	Signer         keys.Signer
	InstallationID string
}

// New builds the admin API from the config.
func New(cfg *config.Config, d *sql.DB, logger *log.Logger) (*Server, error) {
	a := &authn.Service{DB: d, RPID: cfg.Admin.RPID, ServerName: cfg.Admin.ServerName, Origins: cfg.Admin.Origins}
	if cfg.Admin.AttestationRoots != "" {
		pem, err := os.ReadFile(cfg.Admin.AttestationRoots)
		if err != nil {
			return nil, err
		}
		a.AttestationRoots = x509.NewCertPool()
		if !a.AttestationRoots.AppendCertsFromPEM(pem) {
			return nil, errors.New("adminapi: no certificates in attestation_roots")
		}
	}
	return &Server{DB: d, Auth: a, Log: logger, InstallationID: cfg.InstallationID, Rollouts: &rollout.Engine{DB: d, HealthMaxAgeS: cfg.Rollout.HealthMaxAgeMin * 60},
		Enroll: &enroll.Service{DB: d},
		Approvals: &approvals.Service{DB: d, InstallationID: cfg.InstallationID,
			Importer: &publish.Importer{DB: d, InstallationID: cfg.InstallationID, TrustRoots: cfg.TrustRootKeyIDs}}}, nil
}

// Serve runs the admin listener until ctx ends.
func (s *Server) Serve(ctx context.Context, ln net.Listener, certFile, keyFile string) error {
	if err := rbac.EnsureDefaults(ctx, s.DB); err != nil {
		return err
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return err
	}
	hs := &http.Server{Handler: s.Handler(), TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}},
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second, WriteTimeout: 75 * time.Second, IdleTimeout: 120 * time.Second}
	go func() { <-ctx.Done(); hs.Close() }()
	err = hs.ServeTLS(ln, "", "")
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Handler is the HTTP handler.
func (s *Server) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("POST /admin/v1/auth/webauthn/login/begin", s.loginBegin)
	m.HandleFunc("POST /admin/v1/auth/webauthn/login/finish", s.loginFinish)
	m.HandleFunc("GET /admin/v1/session", s.withSession(s.session))
	m.HandleFunc("POST /admin/v1/session/logout", s.logout)
	m.HandleFunc("POST /admin/v1/users/{id}/credentials/begin", s.regBegin)
	m.HandleFunc("POST /admin/v1/users/{id}/credentials/finish", s.regFinish)
	m.HandleFunc("GET /admin/v1/users/{id}/credentials", s.withSession(s.credentials))
	m.HandleFunc("GET /admin/v1/approval-requests", s.withSession(s.requests))
	m.HandleFunc("GET /admin/v1/approval-requests/{id}", s.withSession(s.bundle))
	m.HandleFunc("POST /admin/v1/approvals", s.withSession(s.submit))
	m.HandleFunc("POST /admin/v1/enrollment-tokens", s.withSession(s.tokenCreate))
	m.HandleFunc("GET /admin/v1/enrollment-tokens", s.withSession(s.tokenList))
	m.HandleFunc("DELETE /admin/v1/enrollment-tokens/{hash}", s.withSession(s.tokenRevoke))
	m.HandleFunc("GET /admin/v1/enrollments", s.withSession(s.enrollList))
	m.HandleFunc("POST /admin/v1/enrollments/{id}/{action}", s.withSession(s.enrollDecide))
	m.HandleFunc("GET /admin/v1/groups", s.withSession(s.groups))
	m.HandleFunc("PUT /admin/v1/groups/{name}", s.withSession(s.groupPut))
	m.HandleFunc("DELETE /admin/v1/groups/{name}", s.withSession(s.groupDelete))
	m.HandleFunc("GET /admin/v1/devices/{id}/settings", s.withSession(s.deviceSettings))
	m.HandleFunc("GET /admin/v1/rollouts", s.withSession(s.rollouts))
	m.HandleFunc("POST /admin/v1/rollouts", s.withSession(s.rolloutCreate))
	m.HandleFunc("GET /admin/v1/rollouts/{id}", s.withSession(s.rolloutShow))
	m.HandleFunc("POST /admin/v1/rollouts/{id}/{action}", s.withSession(s.rolloutAction))
	m.HandleFunc("GET /admin/v1/standing-approvals", s.withSession(s.standingList))
	m.HandleFunc("GET /admin/v1/standing-approvals/{id}", s.withSession(s.standingShow))
	m.HandleFunc("GET /admin/v1/schedules", s.withSession(s.scheduleList))
	m.HandleFunc("GET /admin/v1/schedules/{id}", s.withSession(s.scheduleShow))
	m.HandleFunc("POST /admin/v1/jobs/{id}/cancel", s.withSession(s.jobCancel))      // N301
	m.HandleFunc("POST /admin/v1/batches/{id}/cancel", s.withSession(s.batchCancel)) // N301
	if s.GUI != nil {
		m.Handle("/", s.GUI)
	}
	return m
}

const maxBody = 1 << 20

type apiError struct {
	Error   string `json:"error"`
	Message string `json:"message,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, apiError{Error: code, Message: msg})
}

func (s *Server) fail(w http.ResponseWriter, err error) {
	var ar *approvals.RefusedError
	switch {
	case errors.As(err, &ar):
		writeErr(w, http.StatusUnprocessableEntity, string(ar.Code), ar.Err.Error())
	case errors.Is(err, authn.ErrUnauthorized):
		writeErr(w, http.StatusUnauthorized, "E_UNAUTHORIZED", "")
	case errors.Is(err, authn.ErrAttestationRoots):
		writeErr(w, http.StatusConflict, "E_ATTESTATION_ROOTS_REQUIRED", err.Error())
	case errors.Is(err, authn.ErrOIDCApproverOnly):
		writeErr(w, http.StatusForbidden, "E_OIDC_APPROVER_ONLY", err.Error())
	case errors.Is(err, authn.ErrStepUp):
		writeErr(w, http.StatusForbidden, "E_STEP_UP_REQUIRED", err.Error())
	case errors.Is(err, authn.ErrRateLimited):
		writeErr(w, http.StatusTooManyRequests, "E_RATE_LIMITED", err.Error())
	case errors.Is(err, rollout.ErrState), errors.Is(err, enroll.ErrState):
		writeErr(w, http.StatusConflict, "E_STATE", err.Error())
	case errors.Is(err, approvals.ErrNotFound), errors.Is(err, db.ErrNotFound):
		writeErr(w, http.StatusNotFound, "E_NOT_FOUND", err.Error())
	default:
		s.Log.Printf("admin API: %v", err)
		writeErr(w, http.StatusBadRequest, "E_REQUEST", err.Error())
	}
}

// readJSON decodes a body strictly: unknown members refused, one value, at most 1 MiB.
func readJSON(r *http.Request, out any) error {
	b, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		return err
	}
	if len(b) > maxBody {
		return errors.New("body too large")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if t, ok := strings.CutPrefix(h, "Bearer "); ok {
		return strings.TrimSpace(t)
	}
	return ""
}

type handler func(http.ResponseWriter, *http.Request, *authn.Session)

func (s *Server) withSession(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		se, err := s.Auth.Lookup(r.Context(), bearer(r))
		if err != nil {
			s.fail(w, authn.ErrUnauthorized)
			return
		}
		h(w, r, se)
	}
}

func source(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) loginBegin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		User string `json:"user"`
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, err)
		return
	}
	b, err := s.Auth.BeginLogin(r.Context(), req.User)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, b)
}

func (s *Server) loginFinish(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ChallengeID string          `json:"challenge_id"`
		Client      string          `json:"client"`
		Assertion   authn.Assertion `json:"assertion"`
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, err)
		return
	}
	res, err := s.Auth.FinishLogin(r.Context(), req.ChallengeID, req.Client, source(r), req.Assertion)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) session(w http.ResponseWriter, r *http.Request, se *authn.Session) {
	u, _ := authn.UserByID(r.Context(), s.DB, se.UserID)
	name := ""
	if u != nil {
		name = u.Name
	}
	now := time.Now().Unix()
	writeJSON(w, http.StatusOK, map[string]any{"user_id": se.UserID, "user": name, "auth_level": se.AuthLevel, "client": se.Client,
		"step_up": se.StepUp(now), "expires_in": authn.SessionTTL - (now - se.CreatedAt)})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	s.Auth.Logout(r.Context(), bearer(r))
	w.WriteHeader(http.StatusNoContent)
}

// target resolves {id}: "me" (the session's user) or a user ID.
func (s *Server) target(r *http.Request) (string, *authn.Session) {
	se, _ := s.Auth.Lookup(r.Context(), bearer(r))
	id := r.PathValue("id")
	if id == "me" && se != nil {
		id = se.UserID
	}
	return id, se
}

// mayHoldApproverKey: with a session, the session's level counts (N333); with a registration code, the bindings.
func (s *Server) mayHoldApproverKey(ctx context.Context, userID, purpose string, se *authn.Session) error {
	if purpose == "login" {
		return nil
	}
	ok, why, err := rbac.Allowed(ctx, s.DB, userID, rbac.Approve, "", nil)
	if se != nil && se.UserID == userID {
		ok, why, err = rbac.AllowedAt(ctx, s.DB, se.AuthLevel, userID, rbac.Approve, "", nil)
	}
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("an approver key needs permission approve: " + why)
	}
	return nil
}

func (s *Server) regBegin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Purpose          string `json:"purpose"`
		RegistrationCode string `json:"registration_code,omitempty"`
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, err)
		return
	}
	id, se := s.target(r)
	if err := s.mayHoldApproverKey(r.Context(), id, req.Purpose, se); err != nil {
		writeErr(w, http.StatusForbidden, "E_FORBIDDEN", err.Error())
		return
	}
	auth := authn.Authority{Code: req.RegistrationCode}
	if req.RegistrationCode == "" {
		auth.Session = se
	}
	b, err := s.Auth.BeginRegistration(r.Context(), id, req.Purpose, auth, s.regPolicy(r.Context()))
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, b)
}

func (s *Server) regFinish(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ChallengeID      string          `json:"challenge_id"`
		RegistrationCode string          `json:"registration_code,omitempty"`
		Credential       json.RawMessage `json:"credential"`
	}
	if err := readJSON(r, &req); err != nil {
		s.fail(w, err)
		return
	}
	_, se := s.target(r)
	auth := authn.Authority{Code: req.RegistrationCode}
	if req.RegistrationCode == "" {
		auth.Session = se
	}
	c, err := s.Auth.FinishRegistration(r.Context(), req.ChallengeID, req.Credential, auth, s.regPolicy(r.Context()))
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, c)
}

// regPolicy is the current POLICY's rules for approver keys.
func (s *Server) regPolicy(ctx context.Context) authn.RegPolicy {
	var rp authn.RegPolicy
	if pol, err := db.CurrentPolicy(ctx, s.DB); err == nil && pol != nil {
		rp.RequireDeviceBound, rp.AllowedAAGUIDs = pol.ApprovalRules.RequireDeviceBound, pol.ApprovalRules.AllowedAAGUIDs
	}
	return rp
}

func (s *Server) credentials(w http.ResponseWriter, r *http.Request, se *authn.Session) {
	id := r.PathValue("id")
	if id == "me" {
		id = se.UserID
	}
	if id != se.UserID {
		if ok, _, _ := rbac.AllowedAt(r.Context(), s.DB, se.AuthLevel, se.UserID, rbac.ManageUsers, "", nil); !ok {
			writeErr(w, http.StatusForbidden, "E_FORBIDDEN", "")
			return
		}
	}
	cs, err := authn.Credentials(r.Context(), s.DB, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	if cs == nil {
		cs = []authn.Credential{}
	}
	writeJSON(w, http.StatusOK, cs)
}

func (s *Server) approver(w http.ResponseWriter, r *http.Request, se *authn.Session) bool {
	ok, why, err := rbac.AllowedAt(r.Context(), s.DB, se.AuthLevel, se.UserID, rbac.Approve, "", nil)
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

func (s *Server) requests(w http.ResponseWriter, r *http.Request, se *authn.Session) {
	if !s.approver(w, r, se) {
		return
	}
	l, err := s.Approvals.List(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, l)
}

func (s *Server) bundle(w http.ResponseWriter, r *http.Request, se *authn.Session) {
	if !s.approver(w, r, se) {
		return
	}
	b, err := s.Approvals.Bundle(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, b)
}

func (s *Server) submit(w http.ResponseWriter, r *http.Request, se *authn.Session) {
	if !s.approver(w, r, se) {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil || len(raw) > maxBody {
		writeErr(w, http.StatusRequestEntityTooLarge, string(refusal.TooLarge), "")
		return
	}
	res, err := s.Approvals.Submit(r.Context(), bytes.TrimSpace(raw), se.UserID)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}
