// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package oidc_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"mmp/server/internal/authn"
	"mmp/server/internal/config"
	"mmp/server/internal/oidc"
	"mmp/server/internal/rbac"
	"mmp/server/internal/testdb"
)

// The Keycloak end-to-end test (slice 11b) runs against a real Keycloak with the realms in testdata/keycloak
// (realm mmp: alice in mmp-admins, bob in mmp-operators; realm other: alice), started with
//
//	KC_BOOTSTRAP_ADMIN_USERNAME=admin KC_BOOTSTRAP_ADMIN_PASSWORD=admin-LAB-ONLY kc.sh start-dev --http-port 8080 --import-realm
//
// and MMP_KEYCLOAK_URL=http://localhost:8080. It is skipped without it.

const kcSecret = "kc-test-secret-LAB-ONLY"

var formRe = regexp.MustCompile(`<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"`)

func kcURL(t *testing.T) string {
	u := os.Getenv("MMP_KEYCLOAK_URL")
	if u == "" {
		t.Skip("MMP_KEYCLOAK_URL not set; skipping the Keycloak test")
	}
	return strings.TrimSuffix(u, "/")
}

// kcBrowserLogin follows an authorization URL through Keycloak's login form and returns the redirect back.
func kcBrowserLogin(t *testing.T, authURL, user, pw string) url.Values {
	t.Helper()
	j, _ := cookiejar.New(nil)
	jar := insecureJar{j}
	kc, _ := url.Parse(authURL)
	c := &http.Client{Jar: jar, CheckRedirect: func(r *http.Request, _ []*http.Request) error {
		if r.URL.Host != kc.Host {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	resp, err := c.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	m := formRe.FindSubmatch(body)
	if m == nil {
		t.Fatalf("no Keycloak login form (%s):\n%.2000s", resp.Status, body)
	}
	resp, err = c.PostForm(html.UnescapeString(string(m[1])), url.Values{"username": {user}, "password": {pw}, "credentialId": {""}})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("login form: %s\n%.2000s", resp.Status, b)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	return loc.Query()
}

// insecureJar keeps Keycloak's Secure cookies on http://localhost, as browsers do for localhost (Go's jar doesn't).
type insecureJar struct{ *cookiejar.Jar }

func (j insecureJar) SetCookies(u *url.URL, cs []*http.Cookie) {
	for _, c := range cs {
		c.Secure = false
	}
	j.Jar.SetCookies(u, cs)
}

// kcAdmin calls the Keycloak admin API as the bootstrap admin.
type kcAdmin struct {
	t    *testing.T
	base string
	tok  string
}

func newKCAdmin(t *testing.T, base string) *kcAdmin {
	resp, err := http.PostForm(base+"/realms/master/protocol/openid-connect/token", url.Values{"grant_type": {"password"}, "client_id": {"admin-cli"},
		"username": {"admin"}, "password": {"admin-LAB-ONLY"}})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var tk struct {
		AccessToken string `json:"access_token"`
	}
	json.NewDecoder(resp.Body).Decode(&tk)
	if tk.AccessToken == "" {
		t.Fatalf("Keycloak admin token: %s", resp.Status)
	}
	return &kcAdmin{t: t, base: base + "/admin/realms/mmp", tok: tk.AccessToken}
}

func (k *kcAdmin) do(method, path string, out any) {
	k.t.Helper()
	req, _ := http.NewRequest(method, k.base+path, nil)
	req.Header.Set("Authorization", "Bearer "+k.tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		k.t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(resp.Body)
		k.t.Fatalf("%s %s: %s %s", method, path, resp.Status, b)
	}
	if out != nil {
		json.NewDecoder(resp.Body).Decode(out)
	}
}

func (k *kcAdmin) id(path, field, value string) string {
	var xs []map[string]any
	k.do("GET", path, &xs)
	for _, x := range xs {
		if x[field] == value {
			return x["id"].(string)
		}
	}
	k.t.Fatalf("no %s=%s in %s", field, value, path)
	return ""
}

// membership adds (true) or removes a user's group.
func (k *kcAdmin) membership(user, group string, in bool) {
	uid := k.id("/users?exact=true&username="+user, "username", user)
	gid := k.id("/groups?search="+group, "name", group)
	m := "DELETE"
	if in {
		m = "PUT"
	}
	k.do(m, "/users/"+uid+"/groups/"+gid, nil)
}

// rawToken runs its own code flow (PKCE, nonce) against a realm and returns the ID token and its nonce.
func rawToken(t *testing.T, base, realm, user, pw string) (string, string) {
	t.Helper()
	ep := base + "/realms/" + realm + "/protocol/openid-connect"
	oc := &oauth2.Config{ClientID: "mmp-gui", ClientSecret: kcSecret, RedirectURL: "https://mmp.example.test:9443/auth/oidc/kc/callback",
		Endpoint: oauth2.Endpoint{AuthURL: ep + "/auth", TokenURL: ep + "/token"}, Scopes: []string{"openid", "profile"}}
	v, nonce := oauth2.GenerateVerifier(), fmt.Sprintf("n%d", time.Now().UnixNano())
	q := kcBrowserLogin(t, oc.AuthCodeURL("st", oauth2.S256ChallengeOption(v), oauth2.SetAuthURLParam("nonce", nonce)), user, pw)
	tok, err := oc.Exchange(context.Background(), q.Get("code"), oauth2.VerifierOption(v))
	if err != nil {
		t.Fatal(err)
	}
	return tok.Extra("id_token").(string), nonce
}

func TestKeycloak(t *testing.T) {
	base := kcURL(t)
	d, _ := testdb.New(t)
	ctx := context.Background()
	rbac.EnsureDefaults(ctx, d)
	issuer := base + "/realms/mmp"
	mk := func(name string, req map[string][]string, pr bool) (*oidc.Provider, config.OIDCProvider) {
		pc := config.OIDCProvider{Name: name, DisplayName: "Keycloak", Issuer: issuer, ClientID: "mmp-gui", ClientSecretCredential: "x",
			GroupsClaim: "groups", UsernameClaim: "preferred_username", RedirectURL: "https://mmp.example.test:9443/auth/oidc/" + name + "/callback",
			Sync: "keycloak", RequiredClaims: req, PhishingResistant: pr}
		p, err := oidc.NewProvider(pc, kcSecret)
		if err != nil {
			t.Fatal(err)
		}
		return p, pc
	}
	// kc: acr 1 (a fresh password sign-in) is required; marked phishing-resistant for the test only (LAB ONLY:
	// a password isn't). kc-strict requires amr hwk, which this Keycloak doesn't send.
	p1, c1 := mk("kc", map[string][]string{"acr": {"1"}}, true)
	p2, c2 := mk("kc-strict", map[string][]string{"amr": {"hwk"}}, true)
	// N328 with a configurable claim: Keycloak answers a claims request for acr (it has no acrs); the client maps
	// acr mmp-c1 to LoA 1 (acr.loa.map), next to 1, so mmp-c1 comes back only when asked for.
	p3, c3 := mk("kc-acr", map[string][]string{"acr": {"mmp-c1"}}, true)
	p3.Cfg.ClaimsRequest = json.RawMessage(`{"id_token":{"acr":{"essential":true,"values":["mmp-c1"]}}}`)
	c3.ClaimsRequest = p3.Cfg.ClaimsRequest
	p4, c4 := mk("kc-acr-unasked", map[string][]string{"acr": {"mmp-c1"}}, true)
	lg := log.New(io.Discard, "", 0)
	if testing.Verbose() {
		lg = log.New(os.Stderr, "keycloak test: ", 0)
	}
	a := &authn.Service{DB: d}
	svc := &oidc.Service{DB: d, Auth: a, Providers: []*oidc.Provider{p1, p2, p3, p4}, Log: lg}
	adm := &oidc.Admin{DB: d, Providers: []config.OIDCProvider{c1, c2, c3, c4}}
	adm.AddMapping(ctx, "kc", "mmp-admins", "admin", "test")
	adm.AddMapping(ctx, "kc", "mmp-operators", "operator", "test")
	ka := newKCAdmin(t, base)
	t.Cleanup(func() { ka.membership("bob", "mmp-operators", true) })

	login := func(provider, user, pw string, tamper func(*string)) (*oidc.Result, error) {
		authURL, state, err := svc.Start(ctx, provider, "/", "")
		if err != nil {
			t.Fatal(err)
		}
		q := kcBrowserLogin(t, authURL, user, pw)
		if tamper != nil {
			tamper(&state)
		}
		return svc.Finish(ctx, provider, q.Get("state"), state, q.Get("code"), "192.0.2.9")
	}
	roles := func(uid string) []string {
		bs, _ := rbac.Bindings(ctx, d, uid)
		var out []string
		for _, b := range bs {
			out = append(out, b.Role+"/"+b.Source)
		}
		return out
	}

	// Sign-in and group → role.
	ra, err := login("kc", "alice", "alice-LAB-ONLY", nil)
	if err != nil {
		t.Fatal(err)
	}
	if ra.User != "alice (kc)" || ra.Level != "webauthn" || !slices.Equal(roles(ra.UserID), []string{"admin/oidc_group"}) {
		t.Fatalf("alice: %+v %v", ra, roles(ra.UserID))
	}
	rb, err := login("kc", "bob", "bob-LAB-ONLY", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(roles(rb.UserID), []string{"operator/oidc_group"}) {
		t.Fatalf("bob: %v", roles(rb.UserID))
	}
	// A removed group: the binding goes at the sync, and at the next sign-in.
	ka.membership("bob", "mmp-operators", false)
	for _, r := range svc.Sync(ctx) {
		if r.Err != nil {
			t.Fatalf("sync %+v", r)
		}
	}
	if len(roles(rb.UserID)) != 0 {
		t.Fatalf("after sync: %v", roles(rb.UserID))
	}
	ka.membership("bob", "mmp-operators", true)
	if _, err := login("kc", "bob", "bob-LAB-ONLY", nil); err != nil || !slices.Equal(roles(rb.UserID), []string{"operator/oidc_group"}) {
		t.Fatalf("group back: %v %v", err, roles(rb.UserID))
	}
	ka.membership("bob", "mmp-operators", false)
	if _, err := login("kc", "bob", "bob-LAB-ONLY", nil); err != nil || len(roles(rb.UserID)) != 0 {
		t.Fatalf("group gone at sign-in: %v %v", err, roles(rb.UserID))
	}
	ka.membership("bob", "mmp-operators", true)

	var rf *oidc.Refused
	// A wrong state.
	if _, err := login("kc", "alice", "alice-LAB-ONLY", func(s *string) { *s = strings.Repeat("a", 64) }); !errors.As(err, &rf) {
		t.Fatalf("wrong state: %v", err)
	}
	// A missing required claim.
	if _, err := login("kc-strict", "alice", "alice-LAB-ONLY", nil); !errors.As(err, &rf) || !strings.Contains(rf.Reason, "required claim amr") {
		t.Fatalf("missing claim: %v", err)
	}
	// The claims request (acr mmp-c1): webauthn level; without it Keycloak sends acr 1 and the sign-in is refused;
	// step-up sends the claims request again.
	rc, err := login("kc-acr", "alice", "alice-LAB-ONLY", nil)
	if err != nil || rc.Level != "webauthn" {
		t.Fatalf("claims request: %+v %v", rc, err)
	}
	if _, err := login("kc-acr-unasked", "alice", "alice-LAB-ONLY", nil); !errors.As(err, &rf) || !strings.Contains(rf.Reason, "required claim acr") {
		t.Fatalf("acr without the claims request: %v", err)
	}
	authURL, state, err := svc.Start(ctx, "kc-acr", "/", rc.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if u, _ := url.Parse(authURL); u.Query().Get("claims") == "" || u.Query().Get("prompt") != "login" {
		t.Fatalf("step-up request %s", authURL)
	}
	q := kcBrowserLogin(t, authURL, "alice", "alice-LAB-ONLY")
	if su, err := svc.Finish(ctx, "kc-acr", q.Get("state"), state, q.Get("code"), "192.0.2.9"); err != nil || !su.StepUp || su.UserID != rc.UserID {
		t.Fatalf("step-up: %+v %v", su, err)
	}
	// Real tokens: a wrong nonce, a token of another issuer (realm other), an expired token.
	raw, nonce := rawToken(t, base, "mmp", "alice", "alice-LAB-ONLY")
	if _, err := svc.Verify(ctx, p1, raw, nonce); err != nil {
		t.Fatalf("own token: %v", err)
	}
	if _, err := svc.Verify(ctx, p1, raw, "another-nonce"); !errors.As(err, &rf) || !strings.Contains(rf.Reason, "nonce") {
		t.Fatalf("wrong nonce: %v", err)
	}
	other, on := rawToken(t, base, "other", "alice", "alice-LAB-ONLY")
	if _, err := svc.Verify(ctx, p1, other, on); !errors.As(err, &rf) {
		t.Fatalf("another issuer's token: %v", err)
	}
	t.Logf("another issuer's token: %s", rf.Reason)
	svc.Now = func() time.Time { return time.Now().Add(time.Hour) }
	if _, err := svc.Verify(ctx, p1, raw, nonce); !errors.As(err, &rf) || !strings.Contains(rf.Reason, "expired") {
		t.Fatalf("expired: %v", err)
	}
	svc.Now = nil
	var n int
	d.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action IN ('auth.login', 'auth.login_failed', 'role_binding.add', 'role_binding.remove')").Scan(&n)
	t.Logf("audit rows for sign-ins and binding changes: %d", n)
}

// kcAuthorize opens an authorization URL in a browser with a cookie jar: either Keycloak signs in silently (its SSO
// session) and redirects back at once (form false), or it shows the login form, which is filled in.
func kcAuthorize(t *testing.T, c *http.Client, authURL, user, pw string) (url.Values, bool) {
	t.Helper()
	resp, err := c.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode == http.StatusFound {
		loc, _ := url.Parse(resp.Header.Get("Location"))
		return loc.Query(), false
	}
	m := formRe.FindSubmatch(body)
	if m == nil {
		t.Fatalf("neither a redirect nor the login form: %s", resp.Status)
	}
	resp, err = c.PostForm(html.UnescapeString(string(m[1])), url.Values{"username": {user}, "password": {pw}, "credentialId": {""}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("login form: %s", resp.Status)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	return loc.Query(), true
}

// RP-initiated logout against a real Keycloak: without it the provider's SSO session signs the user in again
// silently; after the end_session_endpoint with id_token_hint the next sign-in shows the login form. prompt=login
// (config) asks every time even while the SSO session lasts.
func TestKeycloakLogout(t *testing.T) {
	base := kcURL(t)
	d, _ := testdb.New(t)
	ctx := context.Background()
	rbac.EnsureDefaults(ctx, d)
	mk := func(name, prompt string) *oidc.Provider {
		pc := config.OIDCProvider{Name: name, DisplayName: "Keycloak", Issuer: base + "/realms/mmp", ClientID: "mmp-gui", ClientSecretCredential: "x",
			GroupsClaim: "groups", UsernameClaim: "preferred_username", RedirectURL: "https://mmp.example.test:9443/auth/oidc/" + name + "/callback",
			PostLogoutRedirectURL: "https://mmp.example.test:9443/login", Prompt: prompt}
		p, err := oidc.NewProvider(pc, kcSecret)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	a := &authn.Service{DB: d}
	svc := &oidc.Service{DB: d, Auth: a, Providers: []*oidc.Provider{mk("kc", ""), mk("kc-prompt", "login")}, Log: log.New(io.Discard, "", 0)}
	j, _ := cookiejar.New(nil)
	kcHost, _ := url.Parse(base)
	c := &http.Client{Jar: insecureJar{j}, CheckRedirect: func(r *http.Request, _ []*http.Request) error {
		if r.URL.Host != kcHost.Host {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	signIn := func(provider string) (*oidc.Result, bool) {
		authURL, state, err := svc.Start(ctx, provider, "/", "")
		if err != nil {
			t.Fatal(err)
		}
		q, form := kcAuthorize(t, c, authURL, "alice", "alice-LAB-ONLY")
		r, err := svc.Finish(ctx, provider, q.Get("state"), state, q.Get("code"), "192.0.2.9")
		if err != nil {
			t.Fatal(err)
		}
		return r, form
	}
	r1, form := signIn("kc")
	if !form {
		t.Fatal("first sign-in without the login form")
	}
	// A lab report: the MMP session alone ends, Keycloak's SSO session signs alice in again without a form.
	a.Logout(ctx, r1.Session)
	r2, form := signIn("kc")
	if form {
		t.Fatal("expected a silent SSO sign-in before the RP-initiated logout")
	}
	// prompt=login: the form even while the SSO session lasts.
	if _, form := signIn("kc-prompt"); !form {
		t.Fatal("prompt=login didn't show the login form")
	}
	// RP-initiated logout: MMP session gone, then the end_session_endpoint.
	prov, idToken := a.SessionOIDC(ctx, r2.Session)
	if prov != "kc" || idToken == "" {
		t.Fatalf("session OIDC %q, token %d bytes", prov, len(idToken))
	}
	a.Logout(ctx, r2.Session)
	if _, err := a.Lookup(ctx, r2.Session); err == nil {
		t.Fatal("MMP session still valid")
	}
	end, ok := svc.EndSessionURL("kc", idToken)
	if !ok {
		t.Fatal("Keycloak has no end_session_endpoint?")
	}
	resp, err := c.Get(end)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	loc, _ := url.Parse(resp.Header.Get("Location"))
	eu, _ := url.Parse(end)
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(resp.Header.Get("Location"), "https://mmp.example.test:9443/login") ||
		loc.Query().Get("state") != eu.Query().Get("state") {
		t.Fatalf("end session: %s %s\n%.500s", resp.Status, resp.Header.Get("Location"), b)
	}
	// The Keycloak session is gone: the next sign-in shows the form.
	if _, form := signIn("kc"); !form {
		t.Fatal("signed in silently after the RP-initiated logout")
	}
}
