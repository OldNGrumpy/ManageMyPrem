// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui

import (
	"errors"

	"mmp/server/internal/authn"
	"net/http"
	"net/url"

	"mmp/server/internal/oidc"
	"mmp/server/internal/rbac"
)

// OIDC sign-in (slice 11b, LLD Server 8.1): "Sign in with <provider>" links on the sign-in page start the
// authorization code flow; the provider redirects back to /auth/oidc/<name>/callback. The flow's state is also kept
// in the __Host-mmp_oidc cookie (SameSite=Lax: it must come back on the provider's cross-site redirect), so only the
// browser that started a sign-in can finish it. The session cookie is SameSite=Strict, which a browser leaves out on
// a navigation that a cross-site redirect started, so the callback answers with a page that continues to the target
// itself (static/mmp.js), a new same-site navigation.
const oidcCookie = "__Host-mmp_oidc"

// providerLink is a sign-in or step-up link of the templates.
type providerLink struct{ Name, DisplayName, URL string }

func (s *Server) providerLinks(next string) []providerLink {
	var out []providerLink
	if s.OIDC == nil {
		return nil
	}
	for _, p := range s.OIDC.Providers {
		out = append(out, providerLink{Name: p.Cfg.Name, DisplayName: p.Cfg.DisplayName,
			URL: "/auth/oidc/" + url.PathEscape(p.Cfg.Name) + "/start?next=" + url.QueryEscape(next)})
	}
	return out
}

func localNext(next string) string {
	if len(next) == 0 || next[0] != '/' || (len(next) > 1 && (next[1] == '/' || next[1] == '\\')) {
		return "/"
	}
	return next
}

// oidcStart: GET /auth/oidc/{provider}/start?next=…[&stepup=1]. With stepup, the signed-in user is asked for a
// fresh sign-in at its provider (prompt=login, max_age=300; N335).
func (s *Server) oidcStart(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	if s.OIDC.Provider(name) == nil {
		s.fail(w, r, http.StatusNotFound, errors.New("no such sign-in provider"))
		return
	}
	next := localNext(r.URL.Query().Get("next"))
	stepUser, replace := "", ""
	if r.URL.Query().Get("stepup") == "1" {
		se := s.sessionOf(r)
		if se == nil {
			http.Redirect(w, r, "/login?next="+url.QueryEscape(next), http.StatusSeeOther)
			return
		}
		stepUser = se.UserID
		if c, err := r.Cookie(sessionCookie); err == nil {
			replace = authn.SessionKey(c.Value)
		}
	}
	to, state, err := s.OIDC.StartReplacing(r.Context(), name, next, stepUser, replace)
	if err != nil {
		s.Log.Printf("gui: oidc start %s: %v", name, err)
		s.fail(w, r, http.StatusBadGateway, errors.New("the sign-in provider can't be reached; try again or sign in with a security key"))
		return
	}
	http.SetCookie(w, &http.Cookie{Name: oidcCookie, Value: state, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		MaxAge: oidc.FlowTTL})
	http.Redirect(w, r, to, http.StatusSeeOther)
}

// oidcCallback: GET /auth/oidc/{provider}/callback?state=…&code=… (or error=…).
func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("provider")
	http.SetCookie(w, &http.Cookie{Name: oidcCookie, Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: -1})
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		s.Log.Printf("gui: oidc %s: the provider answered %s: %.200s", name, e, q.Get("error_description"))
		w.WriteHeader(http.StatusUnauthorized)
		s.render(w, r, "error", "Sign-in failed", "", "The sign-in provider refused the sign-in ("+e+"). Try again or sign in with a security key.")
		return
	}
	cookie := ""
	if c, err := r.Cookie(oidcCookie); err == nil {
		cookie = c.Value
	}
	res, err := s.OIDC.Finish(r.Context(), name, q.Get("state"), cookie, q.Get("code"), sourceIP(r))
	var rf *oidc.Refused
	if errors.As(err, &rf) {
		// N335: the reason in plain words, and a link that retries what the user was doing (the step-up of the
		// action's page, or the sign-in), not the dashboard.
		next := localNext(rf.Next)
		d := map[string]any{"Message": rf.Message(), "Next": next, "StepUp": rf.StepUp, "Provider": rf.Provider}
		start := "/auth/oidc/" + url.PathEscape(name) + "/start?next=" + url.QueryEscape(next)
		if rf.StepUp {
			start = "/auth/oidc/" + url.PathEscape(name) + "/start?stepup=1&next=" + url.QueryEscape(next)
		}
		if s.OIDC.Provider(name) != nil {
			d["Retry"] = start
		}
		w.WriteHeader(http.StatusUnauthorized)
		s.render(w, r, "signinfailed", "Sign-in failed", "", d)
		return
	}
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	if res.StepUp { // the replaced session went in Finish; a cookie sent anyway (same-site redirect) goes too
		if c, err := r.Cookie(sessionCookie); err == nil {
			s.Auth.LogoutKey(r.Context(), authn.SessionKey(c.Value), res.UserID)
		}
	}
	setSession(w, res.Session)
	// N333: in a totp-level session the step-up permissions of these roles are absent; the page says so and waits
	// for a click instead of continuing at once.
	var dropped []string
	if res.Level != "webauthn" {
		roles, err := rbac.DroppedRoles(r.Context(), s.DB, res.UserID)
		if err != nil {
			s.fail(w, r, http.StatusInternalServerError, err)
			return
		}
		for _, ro := range roles {
			dropped = append(dropped, ro+" (needs a webauthn-level sign-in)")
		}
	}
	s.render(w, r, "continue", "Signed in", "", map[string]any{"Next": localNext(res.Next), "User": res.User, "Level": res.Level, "Dropped": dropped})
}

// sessionOf looks up the session cookie outside wrap("session").
func (s *Server) sessionOf(r *http.Request) *struct{ UserID string } {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil
	}
	se, err := s.Auth.Lookup(r.Context(), c.Value)
	if err != nil || se.Client != "browser" {
		return nil
	}
	return &struct{ UserID string }{se.UserID}
}

// stepUpProvider is the provider a signed-in OIDC user steps up with, if its sessions reach the webauthn level.
func (s *Server) stepUpProvider(r *http.Request, uid, back string) *providerLink {
	if s.OIDC == nil {
		return nil
	}
	var name string
	if err := s.DB.QueryRowContext(r.Context(), "SELECT provider FROM oidc_identities WHERE user_id = ?", uid).Scan(&name); err != nil {
		return nil
	}
	p := s.OIDC.Provider(name)
	if p == nil || !p.Cfg.PhishingResistant {
		return nil
	}
	return &providerLink{Name: name, DisplayName: p.Cfg.DisplayName,
		URL: "/auth/oidc/" + url.PathEscape(name) + "/start?stepup=1&next=" + url.QueryEscape(localNext(back))}
}

// access is the read-only roles and sign-in view (manage-users): roles and permissions, bindings with their source,
// the OIDC providers, group mappings and identities. Changes are made with mmp-admin role|oidc.
func (s *Server) access(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	roles, err := rbac.Roles(ctx, s.DB)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	binds, err := rbac.Bindings(ctx, s.DB, "")
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	maps, err := oidc.Mappings(ctx, s.DB, "")
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	idents, err := oidc.Identities(ctx, s.DB)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err)
		return
	}
	type prov struct {
		Name, DisplayName, Issuer, Level, Sync, Redirect, ClaimsRequest string
		Required                                                        map[string][]string
	}
	var provs []prov
	if s.OIDC != nil {
		for _, p := range s.OIDC.Providers {
			lvl := "totp (no step-up actions)"
			if p.Cfg.PhishingResistant {
				lvl = "webauthn"
			}
			sy := p.Cfg.Sync
			if sy == "" {
				sy = "none (groups change at sign-in)"
			}
			provs = append(provs, prov{p.Cfg.Name, p.Cfg.DisplayName, p.Cfg.Issuer, lvl, sy, p.Cfg.RedirectURL, string(p.Cfg.ClaimsRequest), p.Cfg.RequiredClaims})
		}
	}
	s.render(w, r, "access", "Roles and sign-in", "access", map[string]any{"Roles": roles, "Bindings": binds, "Providers": provs,
		"Mappings": maps, "Identities": idents})
}
