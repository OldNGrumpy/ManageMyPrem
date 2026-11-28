// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui_test

import (
	"errors"
	"io"
	"mmp/common/testauthn"
	"mmp/common/webauthn"
	"mmp/server/internal/approveclient"
	"mmp/server/internal/authn"
	"mmp/server/internal/gui"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"mmp/server/internal/config"
	"mmp/server/internal/oidc"
	"mmp/server/internal/oidc/oidctest"
	"mmp/server/internal/rbac"
)

// withOIDC adds the fake provider "kc" (phishing-resistant: amr must hold hwk) to the world's GUI.
func (w *world) withOIDC() *oidctest.Provider { return w.withOIDCProvider(oidctest.New(w.t)) }

func (w *world) withOIDCProvider(idp *oidctest.Provider) *oidctest.Provider {
	pc := config.OIDCProvider{Name: "kc", DisplayName: "Keycloak", Issuer: idp.Issuer, ClientID: idp.ClientID, ClientSecretCredential: "x",
		GroupsClaim: "groups", UsernameClaim: "preferred_username", RedirectURL: w.srv.URL + "/auth/oidc/kc/callback",
		RequiredClaims: map[string][]string{"amr": {"hwk"}}, PhishingResistant: true, PostLogoutRedirectURL: w.srv.URL + "/login"}
	p, err := oidc.NewProvider(pc, idp.ClientSecret)
	if err != nil {
		w.t.Fatal(err)
	}
	w.g.OIDC = &oidc.Service{DB: w.f.DB, Auth: w.api.Auth, Providers: []*oidc.Provider{p}, Log: w.g.Log}
	adm := &oidc.Admin{DB: w.f.DB, Providers: []config.OIDCProvider{pc}}
	for g, r := range map[string]string{"mmp-admins": "admin", "mmp-operators": "operator"} {
		if _, err := adm.AddMapping(w.ctx, "kc", g, r, "test"); err != nil {
			w.t.Fatal(err)
		}
	}
	idp.AddUser(&oidctest.User{Sub: "u-alice", Username: "alice", Groups: []string{"mmp-admins"}, Claims: map[string]any{"amr": []string{"hwk"}}})
	idp.AddUser(&oidctest.User{Sub: "u-bob", Username: "bob", Groups: []string{"mmp-operators"}, Claims: map[string]any{"amr": []string{"hwk"}}})
	return idp
}

var hrefRe = regexp.MustCompile(`href="(/auth/oidc/kc/start[^"]*)"`)

// oidcLogin follows a start link through the fake provider to the callback; it returns the callback's response.
func (b *browser) oidcLogin(idp *oidctest.Provider, start string) (*http.Response, string) {
	b.w.t.Helper()
	resp, _ := b.get(strings.ReplaceAll(start, "&amp;", "&"))
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), idp.Issuer+"/authorize?") {
		b.w.t.Fatalf("start: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	cb := idp.Login(b.w.t, resp.Header.Get("Location"))
	return b.get(cb.RequestURI())
}

// Slice 11b in the GUI: the sign-in page offers the provider; the flow sets the Lax state cookie, the callback
// signs in and continues same-site; another browser can't finish someone's flow; group roles apply; step-up through
// the provider; the Roles page shows the mappings and identities; approving still needs a POLICY key.
func TestOIDCSignIn(t *testing.T) {
	w := newWorld(t)
	idp := w.withOIDC()
	b := w.browser()
	_, body := b.get("/login?next=/devices")
	m := hrefRe.FindStringSubmatch(body)
	if m == nil || !strings.Contains(body, "Sign in with Keycloak") {
		t.Fatalf("no provider button on the sign-in page:\n%s", body)
	}
	idp.SignIn("u-bob")
	resp, _ := b.get(strings.ReplaceAll(m[1], "&amp;", "&"))
	var state *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == "__Host-mmp_oidc" {
			state = c
		}
	}
	if state == nil || !state.Secure || !state.HttpOnly || state.SameSite != http.SameSiteLaxMode || state.Path != "/" {
		t.Fatalf("state cookie %+v", state)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if q := loc.Query(); q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" || q.Get("state") != state.Value ||
		q.Get("redirect_uri") != w.srv.URL+"/auth/oidc/kc/callback" {
		t.Fatalf("authorization request %v", q)
	}
	cb := idp.Login(t, loc.String())
	// Another browser (no state cookie) can't use the callback.
	other := w.browser()
	if r, _ := other.get(cb.RequestURI()); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("callback in another browser: %d", r.StatusCode)
	}
	r, body := b.get(cb.RequestURI())
	if r.StatusCode != 200 || !strings.Contains(body, `id="continue"`) || !strings.Contains(body, `href="/devices"`) || !strings.Contains(body, "bob (kc)") {
		t.Fatalf("callback: %d\n%s", r.StatusCode, body)
	}
	if b.cookie("__Host-mmp_session") == "" {
		t.Fatal("no session cookie")
	}
	if r, _ := b.get("/devices"); r.StatusCode != 200 {
		t.Fatalf("operator via group: /devices %d", r.StatusCode)
	}
	if r, _ := b.get("/users"); r.StatusCode != 403 {
		t.Fatalf("operator: /users %d", r.StatusCode)
	}
	// The same callback again: refused (single use).
	if r, _ := b.get(cb.RequestURI()); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed callback: %d", r.StatusCode)
	}
	// The provider refuses: an error page, no session.
	idp.SignIn("")
	nb := w.browser()
	if r, body := nb.oidcLogin(idp, m[1]); r.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "access_denied") {
		t.Fatalf("provider refusal: %d", r.StatusCode)
	}

	// alice (admin by group): the Roles page; step-up goes through the provider.
	idp.SignIn("u-alice")
	a := w.browser()
	if r, _ := a.oidcLogin(idp, m[1]); r.StatusCode != 200 {
		t.Fatalf("alice: %d", r.StatusCode)
	}
	if _, body := a.get("/"); !strings.Contains(body, `alice (kc) <span class="level"`) || !strings.Contains(body, ">webauthn</span>") {
		t.Fatal("header without the session level webauthn")
	}
	r, body = a.get("/access")
	for _, want := range []string{"mmp-admins", "alice (kc)", "bob (kc)", "OIDC group", "webauthn", "https://"} {
		if r.StatusCode != 200 || !strings.Contains(body, want) {
			t.Fatalf("/access: %d, no %q", r.StatusCode, want)
		}
	}
	var aliceID string
	w.f.DB.QueryRow("SELECT user_id FROM users WHERE display_name = 'alice (kc)'").Scan(&aliceID)
	w.f.DB.Exec("UPDATE sessions SET auth_at = auth_at - 600 WHERE user_id = ?", aliceID)
	resp, body = a.post("/users/"+aliceID+"/registration-code", url.Values{"purpose": {"approver"}}, nil, false)
	su := regexp.MustCompile(`href="(/auth/oidc/kc/start\?stepup=1[^"]*)"`).FindStringSubmatch(body)
	if resp.StatusCode != 403 || su == nil || !strings.Contains(body, "Confirm with Keycloak") || !strings.Contains(body, `data-auto="1"`) {
		t.Fatalf("step-up page: %d\n%s", resp.StatusCode, body)
	}
	// N357: an OIDC session's auth_at is the provider's auth_time; the reason names the provider.
	if !regexp.MustCompile(`your last authentication at Keycloak was [0-9]+ min ago \(signing in to MMP reused the Keycloak session; limit 5 min\)`).MatchString(body) {
		t.Fatalf("step-up reason for an OIDC session:\n%s", body)
	}
	// N336: the refused POST is kept as a pending action; the step-up returns to /resume/{id}.
	pm := regexp.MustCompile(`next=%2Fresume%2F([0-9a-f-]{36})`).FindStringSubmatch(su[1])
	if pm == nil {
		t.Fatalf("step-up link without the pending action: %s", su[1])
	}
	pending := pm[1]
	var denied int
	w.f.DB.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'access.denied' AND JSON_UNQUOTE(JSON_EXTRACT(data, '$.reason')) LIKE 'step-up required%'").Scan(&denied)
	if denied != 1 {
		t.Fatalf("step-up refusal audited %d times", denied)
	}
	// A stale auth_time from the provider (it re-issued without a fresh sign-in): refused in plain words, with a
	// link that retries the step-up for the same page (N335); the session stays stale.
	idp.AuthTime = time.Now().Add(-10 * time.Minute).Unix()
	if r, body := a.oidcLogin(idp, su[1]); r.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "older than 5 minutes") ||
		!strings.Contains(body, `href="/auth/oidc/kc/start?stepup=1&amp;next=%2Fresume%2F`+pending+`"`) || !strings.Contains(body, "Confirm again with Keycloak") ||
		strings.Contains(body, "Back to the dashboard") {
		t.Fatalf("step-up with a stale auth_time: %d\n%s", r.StatusCode, body)
	}
	if resp, _ := a.post("/users/"+aliceID+"/registration-code", url.Values{"purpose": {"approver"}}, nil, false); resp.StatusCode != 403 {
		t.Fatalf("after a refused step-up: %d", resp.StatusCode)
	}
	idp.AuthTime = 0
	if r, body := a.oidcLogin(idp, su[1]); r.StatusCode != 200 || !strings.Contains(body, `href="/resume/`+pending+`"`) {
		t.Fatalf("step-up sign-in: %d\n%s", r.StatusCode, body)
	}
	if idp.LastAuth.Get("prompt") != "login" || idp.LastAuth.Get("max_age") != "300" {
		t.Fatalf("step-up request %v", idp.LastAuth)
	}
	// The pending action: shown, only in this session, done once with a fresh CSRF token.
	if r, body := a.get("/resume/" + pending); r.StatusCode != 200 || !strings.Contains(body, "Create a one-time registration code (purpose approver) for alice (kc).") {
		t.Fatalf("resume page: %d\n%s", r.StatusCode, body)
	}
	idp.SignIn("u-alice")
	second := w.browser()
	second.oidcLogin(idp, m[1])
	if r, _ := second.get("/resume/" + pending); r.StatusCode != http.StatusGone {
		t.Fatalf("another session's pending action: %d", r.StatusCode)
	}
	if r, _ := a.post("/resume/"+pending, nil, nil, true); r.StatusCode != http.StatusForbidden {
		t.Fatalf("resume without CSRF: %d", r.StatusCode)
	}
	if r, body := a.post("/resume/"+pending, nil, nil, false); r.StatusCode != 200 || !strings.Contains(body, "shown only now") {
		t.Fatalf("resume: %d\n%s", r.StatusCode, body)
	}
	if r, _ := a.post("/resume/"+pending, nil, nil, false); r.StatusCode != http.StatusGone {
		t.Fatalf("second resume: %d", r.StatusCode)
	}
	if resp, body := a.post("/users/"+aliceID+"/registration-code", url.Values{"purpose": {"approver"}}, nil, false); resp.StatusCode != 200 || !strings.Contains(body, "shown only now") {
		t.Fatalf("after step-up: %d", resp.StatusCode)
	}
	// Step-up as another provider user is refused and keeps the old session.
	w.f.DB.Exec("UPDATE sessions SET auth_at = auth_at - 600 WHERE user_id = ?", aliceID)
	idp.SignIn("u-bob")
	if r, _ := a.oidcLogin(idp, su[1]); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("step-up as bob: %d", r.StatusCode)
	}
	if r, body := a.get("/"); r.StatusCode != 200 || !strings.Contains(body, "alice (kc)") {
		t.Fatal("alice's session gone after a refused step-up")
	}
	// Approving needs an approver key in POLICY: alice has the approve permission through admin, but no key.
	if ok, _, _ := rbac.Allowed(w.ctx, w.f.DB, aliceID, rbac.Approve, "", nil); !ok {
		t.Fatal("admin role without approve")
	}
}

// Sign-out: the session row is deleted, the cookie cleared, and the old cookie refused afterwards; after an OIDC
// sign-in the page continues to the provider's end_session_endpoint (id_token_hint, post_logout_redirect_uri,
// client_id, state); a provider without one is named as still signed in.
func TestSignOut(t *testing.T) {
	w := newWorld(t)
	admin := w.user("olle", "both", "admin")
	b := w.signedIn(admin)
	old := b.cookie("__Host-mmp_session")
	resp, _ := b.post("/logout", nil, nil, false)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Fatalf("logout: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	cleared := false
	for _, c := range resp.Cookies() {
		cleared = cleared || (c.Name == "__Host-mmp_session" && c.MaxAge < 0 && c.Value == "")
	}
	if !cleared {
		t.Fatal("session cookie not cleared")
	}
	var n int
	w.f.DB.QueryRow("SELECT COUNT(*) FROM sessions WHERE user_id = ?", admin.id).Scan(&n)
	if n != 0 {
		t.Fatalf("%d session rows left", n)
	}
	// The old cookie, replayed by another browser: refused.
	o := w.browser()
	u, _ := url.Parse(w.srv.URL)
	o.c.Jar.SetCookies(u, []*http.Cookie{{Name: "__Host-mmp_session", Value: old, Path: "/", Secure: true}})
	if r, _ := o.get("/devices"); r.StatusCode != http.StatusSeeOther || !strings.HasPrefix(r.Header.Get("Location"), "/login") {
		t.Fatalf("old cookie: %d", r.StatusCode)
	}

	// OIDC: RP-initiated logout.
	idp := w.withOIDC()
	idp.SignIn("u-bob")
	ob := w.browser()
	if r, _ := ob.oidcLogin(idp, "/auth/oidc/kc/start?next=/"); r.StatusCode != 200 {
		t.Fatalf("oidc sign-in %d", r.StatusCode)
	}
	var idToken string
	w.f.DB.QueryRow("SELECT id_token FROM sessions WHERE oidc_provider = 'kc'").Scan(&idToken)
	if idToken == "" {
		t.Fatal("no ID token kept with the session")
	}
	resp, body := ob.post("/logout", nil, nil, false)
	m := regexp.MustCompile(`id="continue"[^>]*href="([^"]+)"|href="([^"]+)"[^>]*id="continue"`).FindStringSubmatch(body)
	if resp.StatusCode != 200 || m == nil {
		t.Fatalf("oidc logout: %d\n%s", resp.StatusCode, body)
	}
	href := strings.ReplaceAll(m[1]+m[2], "&amp;", "&")
	lu, _ := url.Parse(href)
	q := lu.Query()
	if !strings.HasPrefix(href, idp.Issuer+"/logout?") || q.Get("id_token_hint") != idToken || q.Get("post_logout_redirect_uri") != w.srv.URL+"/login" ||
		q.Get("client_id") != idp.ClientID || len(q.Get("state")) != 32 {
		t.Fatalf("end session URL %s", href)
	}
	w.f.DB.QueryRow("SELECT COUNT(*) FROM sessions WHERE oidc_provider = 'kc'").Scan(&n)
	if n != 0 || ob.cookie("__Host-mmp_session") != "" {
		t.Fatal("OIDC session not destroyed")
	}

	// A provider without end_session_endpoint.
	w2 := newWorld(t)
	idp2 := oidctest.New(t)
	idp2.NoEndSession = true
	w2.withOIDCProvider(idp2)
	idp2.SignIn("u-bob")
	b2 := w2.browser()
	if r, _ := b2.oidcLogin(idp2, "/auth/oidc/kc/start?next=/"); r.StatusCode != 200 {
		t.Fatalf("sign-in %d", r.StatusCode)
	}
	if resp, body := b2.post("/logout", nil, nil, false); resp.StatusCode != 200 || !strings.Contains(body, "You are signed out of MMP. Your Keycloak session is still active.") {
		t.Fatalf("no end session: %d\n%s", resp.StatusCode, body)
	}
}

// N333: permissions are evaluated per request with the session's level. A totp-level session that gains admin later
// (a mapping applied by recompute/sync, or a direct binding) still can't reach Users or manage devices, in the GUI
// and on the admin API with its token as bearer; the same user in a webauthn-level session can. The "Signed in" page
// names the dropped roles.
func TestSessionLevelPermissions(t *testing.T) {
	w := newWorld(t)
	idp := oidctest.New(t)
	pc := config.OIDCProvider{Name: "kc", DisplayName: "Keycloak", Issuer: idp.Issuer, ClientID: idp.ClientID, ClientSecretCredential: "x",
		GroupsClaim: "groups", UsernameClaim: "preferred_username", RedirectURL: w.srv.URL + "/auth/oidc/kc/callback"} // totp level
	p, err := oidc.NewProvider(pc, idp.ClientSecret)
	if err != nil {
		t.Fatal(err)
	}
	w.g.OIDC = &oidc.Service{DB: w.f.DB, Auth: w.api.Auth, Providers: []*oidc.Provider{p}, Log: w.g.Log}
	if _, err := (&oidc.Admin{DB: w.f.DB, Providers: []config.OIDCProvider{pc}}).AddMapping(w.ctx, "kc", "g-ops", "operator", "test"); err != nil {
		t.Fatal(err)
	}
	idp.AddUser(&oidctest.User{Sub: "u-carol", Username: "carol", Groups: []string{"g-ops"}})
	idp.SignIn("u-carol")
	b := w.browser()
	r, body := b.oidcLogin(idp, "/auth/oidc/kc/start?next=/")
	if r.StatusCode != 200 || strings.Contains(body, "needs a webauthn-level sign-in") || !strings.Contains(body, `data-auto="1"`) {
		t.Fatalf("operator sign-in: %d\n%s", r.StatusCode, body)
	}
	var uid string
	w.f.DB.QueryRow("SELECT user_id FROM users WHERE display_name = 'carol (kc)'").Scan(&uid)

	// admin arrives through a mapping made while the provider counted as phishing-resistant (applied at once to
	// the stored groups, as a sync would), and also as a direct binding without the check.
	pr := pc
	pr.RequiredClaims, pr.PhishingResistant = map[string][]string{"amr": {"hwk"}}, true
	if cs, err := (&oidc.Admin{DB: w.f.DB, Providers: []config.OIDCProvider{pr}}).AddMapping(w.ctx, "kc", "g-ops", "admin", "test"); err != nil || len(cs) != 1 {
		t.Fatalf("admin mapping applied: %v %v", cs, err)
	}
	rbac.Bind(w.ctx, w.f.DB, uid, "approver")
	if ok, _, _ := rbac.Allowed(w.ctx, w.f.DB, uid, rbac.ManageUsers, "", nil); !ok {
		t.Fatal("the bindings themselves should grant manage-users")
	}
	tok := b.cookie("__Host-mmp_session")
	check := func(level string, want int) {
		t.Helper()
		for _, path := range []string{"/users", "/enrollment", "/approvals", "/access"} {
			if r, _ := b.get(path); r.StatusCode != want {
				t.Errorf("%s session: GET %s = %d, want %d", level, path, r.StatusCode, want)
			}
		}
		if r, _ := b.post("/enrollment/tokens", url.Values{"expires": {"1h"}}, nil, false); (r.StatusCode == http.StatusForbidden) != (want == 403) {
			t.Errorf("%s session: enrollment token create = %d", level, r.StatusCode)
		}
		req, _ := http.NewRequest("GET", w.srv.URL+"/admin/v1/enrollment-tokens", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := w.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if (resp.StatusCode == http.StatusForbidden) != (want == 403) {
			t.Errorf("%s session: admin API enrollment tokens = %d", level, resp.StatusCode)
		}
		if r, _ := b.get("/devices"); r.StatusCode != 200 {
			t.Errorf("%s session: run (devices) %d", level, r.StatusCode)
		}
	}
	check("totp", 403)
	var deniedRows int
	w.f.DB.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'access.denied' AND object_ref = 'POST /enrollment/tokens'").Scan(&deniedRows)
	if deniedRows != 1 {
		t.Errorf("refused POST audited %d times", deniedRows)
	}
	if _, body := b.get("/devices"); !strings.Contains(body, ">totp</span>") {
		t.Error("header without the session level totp")
	}
	if _, body := b.get("/"); strings.Contains(body, `href="/users"`) || strings.Contains(body, `href="/enrollment"`) {
		t.Error("totp session: navigation offers Users or Enrollment")
	}
	// The next totp sign-in names the dropped roles and doesn't continue on its own.
	b2 := w.browser()
	r, body = b2.oidcLogin(idp, "/auth/oidc/kc/start?next=/")
	// (The sign-in's recompute also removed the group admin binding: a totp provider never maps it.)
	if r.StatusCode != 200 || !strings.Contains(body, "approver (needs a webauthn-level sign-in)") || strings.Contains(body, "admin (needs") ||
		!strings.Contains(body, `data-auto="0"`) {
		t.Fatalf("dropped roles: %d\n%s", r.StatusCode, body)
	}
	rbac.Bind(w.ctx, w.f.DB, uid, "admin")
	r, body = w.browser().oidcLogin(idp, "/auth/oidc/kc/start?next=/")
	if !strings.Contains(body, "admin (needs a webauthn-level sign-in)") || !strings.Contains(body, "approver (needs a webauthn-level sign-in)") {
		t.Fatalf("dropped roles with a direct admin binding:\n%s", body)
	}
	// The same user in a webauthn-level session: allowed (decided per request, nothing cached at sign-in).
	w.f.DB.Exec("UPDATE sessions SET auth_level = 'webauthn' WHERE user_id = ?", uid)
	check("webauthn", 200)
}

// N338 (decided, 25 Nov): an OIDC account gets approver-only keys. Codes and registrations for login or
// both are refused (authn, GUI with an audited denial, admin API E_OIDC_APPROVER_ONLY); its approver key can't sign
// in (R217: the login registry takes purpose login and both only); a local account keeps all purposes.
func TestOIDCApproverOnly(t *testing.T) {
	w := newWorld(t)
	idp := w.withOIDC()
	idp.SignIn("u-alice")
	a := w.browser()
	if r, _ := a.oidcLogin(idp, "/auth/oidc/kc/start?next=/"); r.StatusCode != 200 {
		t.Fatalf("sign-in %d", r.StatusCode)
	}
	var aliceID string
	w.f.DB.QueryRow("SELECT user_id FROM users WHERE display_name = 'alice (kc)'").Scan(&aliceID)
	for _, p := range []string{"login", "both"} {
		if _, err := w.api.Auth.RegistrationCode(w.ctx, aliceID, p, "test"); !errors.Is(err, authn.ErrOIDCApproverOnly) {
			t.Fatalf("code %s for an OIDC account: %v", p, err)
		}
		if _, err := w.api.Auth.BeginRegistration(w.ctx, aliceID, p, authn.Authority{Session: &authn.Session{UserID: aliceID}}, authn.RegPolicy{}); !errors.Is(err, authn.ErrOIDCApproverOnly) {
			t.Fatalf("registration %s for an OIDC account: %v", p, err)
		}
	}
	// GUI: the form offers approver only; a forged both is refused, audited.
	if _, body := a.get("/users"); !strings.Contains(body, "OIDC, approver keys only") {
		t.Fatal("Users page doesn't mark the OIDC account")
	}
	r, body := a.post("/users/"+aliceID+"/registration-code", url.Values{"purpose": {"both"}}, nil, false)
	if r.StatusCode != http.StatusForbidden || !strings.Contains(body, "can only get an approver key") {
		t.Fatalf("GUI code both: %d\n%s", r.StatusCode, body)
	}
	var denied int
	w.f.DB.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'access.denied' AND JSON_UNQUOTE(JSON_EXTRACT(data, '$.reason')) LIKE 'an OIDC account%'").Scan(&denied)
	if denied != 1 {
		t.Fatalf("refusal audited %d times", denied)
	}
	// Admin API with the session as bearer.
	req, _ := http.NewRequest("POST", w.srv.URL+"/admin/v1/users/me/credentials/begin", strings.NewReader(`{"purpose":"login"}`))
	req.Header.Set("Authorization", "Bearer "+a.cookie("__Host-mmp_session"))
	req.Header.Set("Content-Type", "application/json")
	resp, err := w.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(b), "E_OIDC_APPROVER_ONLY") {
		t.Fatalf("admin API begin login: %d %s", resp.StatusCode, b)
	}
	// An approver key: allowed, registered, but never a sign-in credential.
	code, err := w.api.Auth.RegistrationCode(w.ctx, aliceID, "approver", "test")
	if err != nil {
		t.Fatal(err)
	}
	k := testauthn.MustNew(webauthn.AlgES256)
	c := &approveclient.Client{BaseURL: w.srv.URL, ServerName: "mmp.example.test", HTTP: w.srv.Client()}
	if _, err := c.Register(aliceID, "approver", code, &testBackend{k}); err != nil {
		t.Fatalf("approver key for an OIDC account: %v", err)
	}
	if st := w.browser().login(&user{name: "alice (kc)", id: aliceID, a: k}, origin); st != http.StatusUnauthorized {
		t.Fatalf("sign-in with an OIDC account's approver key: %d", st)
	}
	var reason string
	w.f.DB.QueryRow("SELECT JSON_UNQUOTE(JSON_EXTRACT(data, '$.reason')) FROM audit_log WHERE action = 'auth.login_failed' ORDER BY seq DESC LIMIT 1").Scan(&reason)
	if !strings.Contains(reason, "no sign-in credential with this key") {
		t.Fatalf("refusal reason %q", reason)
	}
	// A local account: all purposes.
	local, _ := w.api.Auth.CreateUser(w.ctx, "local-olle", false)
	for _, p := range []string{"login", "both", "approver"} {
		if _, err := w.api.Auth.RegistrationCode(w.ctx, local.ID, p, "test"); err != nil {
			t.Fatalf("local %s: %v", p, err)
		}
	}
}

// Brand assets (the brand, served from the embedded static files): content types, the logo in the top bar, on
// the sign-in and About pages with alt text, the favicon links and the manifest.
func TestBrandAssets(t *testing.T) {
	w := newWorld(t)
	b := w.browser()
	for path, ct := range map[string]string{
		"/favicon.ico":                                       "image/x-icon",
		"/static/brand/favicon.ico":                          "image/x-icon",
		"/static/brand/favicon-32.png":                       "image/png",
		"/static/brand/apple-touch-icon.png":                 "image/png",
		"/static/brand/managemyprem-lockup-reversed-352.png": "image/png",
		"/static/brand/managemyprem-lockup-reversed-480.png": "image/png",
		"/static/brand/manifest.webmanifest":                 "application/manifest+json",
		"/static/mmp.css":                                    "text/css; charset=utf-8",
	} {
		r, body := b.get(path)
		if r.StatusCode != 200 || r.Header.Get("Content-Type") != ct || len(body) == 0 || r.Header.Get("Content-Security-Policy") != gui.CSP {
			t.Errorf("%s: %d %q (%d bytes)", path, r.StatusCode, r.Header.Get("Content-Type"), len(body))
		}
	}
	if _, ico := b.get("/favicon.ico"); !strings.HasPrefix(ico, "\x00\x00\x01\x00") {
		t.Error("/favicon.ico isn't an ICO")
	}
	for _, p := range []string{"/login", "/about"} {
		_, body := b.get(p)
		for _, want := range []string{`<img src="/static/brand/managemyprem-lockup-reversed-352.png" width="176" height="36" alt="ManageMyPrem">`,
			`<img src="/static/brand/managemyprem-lockup-reversed-480.png" width="240" height="49" alt="ManageMyPrem">`,
			`<link rel="icon" href="/static/brand/favicon.ico"`, `<link rel="manifest" href="/static/brand/manifest.webmanifest">`} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: no %s", p, want)
			}
		}
	}
}

// N343: the brand exception is served from the embedded files (same text as TRADEMARKS.md in the repository root)
// and linked from the About page next to the source link.
func TestTrademarks(t *testing.T) {
	root, err := os.ReadFile("../../../TRADEMARKS.md")
	if err != nil {
		t.Fatal(err)
	}
	w := newWorld(t)
	b := w.browser()
	r, body := b.get("/static/TRADEMARKS.md")
	if r.StatusCode != 200 || r.Header.Get("Content-Type") != "text/plain; charset=utf-8" || body != string(root) {
		t.Fatalf("/static/TRADEMARKS.md: %d %q, same as the root file: %v", r.StatusCode, r.Header.Get("Content-Type"), body == string(root))
	}
	_, about := b.get("/about")
	for _, want := range []string{`href="/static/TRADEMARKS.md"`, "except the brand assets", `<a href="https://github.com/OldNGrumpy/ManageMyPrem`} {
		if !strings.Contains(about, want) {
			t.Errorf("about: no %s", want)
		}
	}
}
