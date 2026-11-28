// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"

	"mmp/common/approval"
	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/webauthn"
	"mmp/server/internal/approvals"
	"mmp/server/internal/authn"
)

// The JSON calls of static/mmp.js. Each is a POST with the CSRF header and a same-origin Origin.

type browserAssertion struct {
	RawID             string `json:"raw_id"` // base64url credential ID; the key ID is computed here
	AuthenticatorData string `json:"authenticator_data"`
	ClientDataJSON    string `json:"client_data_json"`
	Signature         string `json:"signature"`
	UserHandle        string `json:"user_handle,omitempty"`
}

func (a browserAssertion) keyID() (string, error) {
	raw, err := webauthn.B64.DecodeString(a.RawID)
	if err != nil || len(raw) == 0 {
		return "", errors.New("bad credential ID")
	}
	return ids.WebAuthnKeyID(raw), nil
}

func readJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func jsonErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func sourceIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Query().Get("next")
	if len(next) == 0 || next[0] != '/' || (len(next) > 1 && (next[1] == '/' || next[1] == '\\')) {
		next = "/" // only local paths
	}
	s.render(w, r, "login", "Sign in", "", map[string]any{"Next": next, "ServerName": s.Auth.ServerName, "Providers": s.providerLinks(next)})
}

// authBegin: a sign-in nonce for the user, the RP ID, the server name the challenge is bound to, credential IDs.
func (s *Server) authBegin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		User string `json:"user"`
	}
	if err := readJSON(r, &req); err != nil || req.User == "" || len(req.User) > 255 {
		jsonErr(w, http.StatusBadRequest, "user name required")
		return
	}
	b, err := s.Auth.BeginLogin(r.Context(), req.User)
	if err != nil {
		s.Log.Printf("gui: sign-in begin: %v", err)
		jsonErr(w, http.StatusInternalServerError, "try again")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"challenge_id": b.ChallengeID, "nonce": b.Nonce, "rp_id": b.RPID,
		"credential_ids": b.CredentialIDs, "server_name": s.Auth.ServerName})
}

func (s *Server) finishLogin(r *http.Request) (*authn.LoginResult, error) {
	var req struct {
		ChallengeID string           `json:"challenge_id"`
		Assertion   browserAssertion `json:"assertion"`
	}
	if err := readJSON(r, &req); err != nil {
		return nil, authn.ErrUnauthorized
	}
	kid, err := req.Assertion.keyID()
	if err != nil {
		return nil, authn.ErrUnauthorized
	}
	return s.Auth.FinishLogin(r.Context(), req.ChallengeID, "browser", sourceIP(r), authn.Assertion{KeyID: kid,
		AuthenticatorData: req.Assertion.AuthenticatorData, ClientDataJSON: req.Assertion.ClientDataJSON, Signature: req.Assertion.Signature,
		UserHandle: req.Assertion.UserHandle})
}

func setSession(w http.ResponseWriter, tok string) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: tok, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
		MaxAge: authn.BrowserMaxLife})
}

func (s *Server) authFinish(w http.ResponseWriter, r *http.Request) {
	res, err := s.finishLogin(r)
	if errors.Is(err, authn.ErrRateLimited) {
		jsonErr(w, http.StatusTooManyRequests, "too many failed sign-ins: wait 15 minutes")
		return
	}
	if err != nil {
		jsonErr(w, http.StatusUnauthorized, "sign-in failed")
		return
	}
	setSession(w, res.Session)
	writeJSON(w, http.StatusOK, map[string]string{"user": res.User})
}

// stepUpFinish: a fresh sign-in by the same user replaces the session (8.1 step-up: auth_at within 5 minutes).
func (s *Server) stepUpFinish(w http.ResponseWriter, r *http.Request) {
	res, err := s.finishLogin(r)
	if err != nil {
		jsonErr(w, http.StatusUnauthorized, "sign-in failed")
		return
	}
	if res.UserID != session(r).UserID {
		s.Auth.Logout(r.Context(), res.Session)
		jsonErr(w, http.StatusForbidden, "that key belongs to another user")
		return
	}
	if c, err := r.Cookie(sessionCookie); err == nil {
		authn.RebindPending(r.Context(), s.DB, res.UserID, authn.SessionKey(c.Value), authn.SessionKey(res.Session)) // N336
		s.Auth.Logout(r.Context(), c.Value)
	}
	setSession(w, res.Session)
	writeJSON(w, http.StatusOK, map[string]string{"user": res.User})
}

// logout ends the MMP session (row deleted, cookie cleared). After an OIDC sign-in it continues to the provider's
// end_session_endpoint (RP-initiated logout) so the provider's own session ends too; the page navigates there itself
// (static/mmp.js), as a form POST may not redirect to another origin under the CSP form-action 'self'. A provider
// without one: the page says its session is still active.
func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	var prov, idToken string
	if c, err := r.Cookie(sessionCookie); err == nil {
		prov, idToken = s.Auth.SessionOIDC(r.Context(), c.Value)
		s.Auth.Logout(r.Context(), c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	if p := s.OIDC.Provider(prov); p != nil {
		u, ok := s.OIDC.EndSessionURL(prov, idToken)
		s.render(w, r, "signedout", "Signed out", "", map[string]any{"Provider": p.Cfg.DisplayName, "URL": u, "EndSession": ok})
		return
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// verified loads and verifies a request bundle as mmp-approve does (approval.Verify against the configured trust
// root pins): the review page shows its Render, the same text mmp-approve show prints.
func (s *Server) verified(r *http.Request, id string) (*approval.Verified, error) {
	b, err := s.Approvals.Bundle(r.Context(), id)
	if err != nil {
		return nil, err
	}
	return approval.Verify(b, s.InstallationID, s.TrustRoots, s.now().Unix())
}

// kindOf is the request kind of a verified bundle.
func kindOf(v *approval.Verified) string {
	switch {
	case v.Record != nil:
		return approval.KindDeviceRecord
	case v.Standing != nil:
		return approval.KindStanding
	case v.Subject.BatchRoot != "":
		return approval.KindBatch
	}
	return approval.KindJob
}

// browserAllowed: the POLICY lets kind be approved from this origin (Common 6.3, 6.4: simple mode; hardened mode
// lists only "client").
func browserAllowed(v *approval.Verified, kind, origin string) bool {
	ar := v.Policy.ApprovalRules
	return slices.Contains(ar.Allowed[kind], "browser") && slices.Contains(ar.Origins["browser"], origin)
}

// originFor is the configured origin of the host the page was requested on (else the first configured origin).
func (s *Server) originFor(r *http.Request) string {
	for _, o := range s.Origins {
		if strings.TrimPrefix(o, "https://") == r.Host {
			return o
		}
	}
	if len(s.Origins) > 0 {
		return s.Origins[0]
	}
	return "https://" + r.Host
}

func (s *Server) requestOrigin(r *http.Request) string {
	if o := r.Header.Get("Origin"); o != "" {
		return o
	}
	return "https://" + r.Host
}

// approveBegin builds the unsigned object (APPROVAL, DEVICE_RECORD or STANDING_APPROVAL) as mmp-approve would, keeps
// it for 2 minutes in auth_challenges (purpose approval, this user) and returns its object digest as the challenge.
func (s *Server) approveBegin(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	v, err := s.verified(r, id)
	if err != nil {
		jsonErr(w, http.StatusConflict, err.Error())
		return
	}
	uid := session(r).UserID
	kind := kindOf(v)
	if !browserAllowed(v, kind, s.requestOrigin(r)) {
		jsonErr(w, http.StatusConflict, fmt.Sprintf("POLICY %d doesn't allow browser approvals of a %s from this origin: approve with mmp-approve approve %s",
			v.Policy.PolicyVersion, kind, id))
		return
	}
	var env *envelope.Envelope
	var digest string
	switch kind {
	case approval.KindDeviceRecord:
		env, digest, err = v.BuildRecord(uid)
	case approval.KindStanding:
		env, digest, err = v.BuildStanding(uid)
	default:
		env, digest, err = v.Build("approve", uid, s.now().Unix())
	}
	if err != nil {
		jsonErr(w, http.StatusConflict, err.Error())
		return
	}
	d, err := digestBytes(digest)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	raw, err := env.JSON()
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	pid := ids.NewUUIDv7()
	if _, err := s.DB.ExecContext(r.Context(), `INSERT INTO auth_challenges (challenge_id, purpose, user_id, nonce, data, expires_at)
		VALUES (?, 'approval', ?, ?, ?, ?)`, pid, uid, d, raw, s.now().Unix()+authn.ChallengeTTL); err != nil {
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	var creds []string
	for _, c := range v.Credentials(uid) {
		creds = append(creds, webauthn.B64.EncodeToString(c))
	}
	writeJSON(w, http.StatusOK, map[string]any{"pending_id": pid, "challenge": webauthn.B64.EncodeToString(d), "rp_id": v.Policy.ApprovalRules.RPID,
		"credential_ids": creds, "digest": digest})
}

// approveFinish adds the browser's assertion to the kept object and submits it like an mmp-approve submission; the
// server's own checks (origin per POLICY, role, counters, threshold) decide.
func (s *Server) approveFinish(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PendingID string           `json:"pending_id"`
		Assertion browserAssertion `json:"assertion"`
	}
	if err := readJSON(r, &req); err != nil {
		jsonErr(w, http.StatusBadRequest, "bad request")
		return
	}
	uid := session(r).UserID
	res, err := s.DB.ExecContext(r.Context(), `UPDATE auth_challenges SET used_at = ? WHERE challenge_id = ? AND purpose = 'approval'
		AND user_id = ? AND used_at IS NULL AND expires_at >= ?`, s.now().Unix(), req.PendingID, uid, s.now().Unix())
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if n, _ := res.RowsAffected(); n != 1 {
		jsonErr(w, http.StatusConflict, "the approval expired: start again")
		return
	}
	var raw []byte
	if err := s.DB.QueryRowContext(r.Context(), "SELECT data FROM auth_challenges WHERE challenge_id = ?", req.PendingID).Scan(&raw); err != nil {
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	var env envelope.Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	kid, err := req.Assertion.keyID()
	if err != nil {
		jsonErr(w, http.StatusBadRequest, err.Error())
		return
	}
	env.Sigs = []envelope.Sig{{Alg: "webauthn", KeyID: kid, AuthenticatorData: req.Assertion.AuthenticatorData,
		ClientDataJSON: req.Assertion.ClientDataJSON, Signature: req.Assertion.Signature, UserHandle: req.Assertion.UserHandle}}
	signed, err := env.JSON()
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	out, err := s.Approvals.Submit(r.Context(), signed, uid)
	var re *approvals.RefusedError
	switch {
	case errors.As(err, &re):
		jsonErr(w, http.StatusUnprocessableEntity, fmt.Sprintf("%s: %v", re.Code, re.Err))
		return
	case err != nil:
		jsonErr(w, http.StatusConflict, err.Error())
		return
	}
	msg := "approval accepted"
	if out.Complete {
		msg += fmt.Sprintf("; approvals complete, %d job(s) ready", out.JobsReady)
	} else if out.Incomplete != "" {
		msg += "; still waiting: " + out.Incomplete
	}
	writeJSON(w, http.StatusOK, map[string]any{"message": msg, "complete": out.Complete})
}

func digestBytes(d string) ([]byte, error) {
	if len(d) != 71 || d[:7] != "sha256:" {
		return nil, errors.New("bad digest")
	}
	b := make([]byte, 32)
	if _, err := fmt.Sscanf(d[7:], "%x", &b); err != nil {
		return nil, err
	}
	return b, nil
}

var _ = sql.ErrNoRows
