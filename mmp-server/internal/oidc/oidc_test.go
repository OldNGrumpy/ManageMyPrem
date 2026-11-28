// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package oidc_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"mmp/server/internal/authn"
	"mmp/server/internal/config"
	"mmp/server/internal/db"
	"mmp/server/internal/oidc"
	"mmp/server/internal/oidc/oidctest"
	"mmp/server/internal/rbac"
	"mmp/server/internal/testdb"
)

type env struct {
	t    *testing.T
	ctx  context.Context
	d    *sql.DB
	idp  *oidctest.Provider
	svc  *oidc.Service
	adm  *oidc.Admin
	auth *authn.Service
	cfg  config.OIDCProvider
}

func newEnv(t *testing.T, mod func(*config.OIDCProvider)) *env {
	d, _ := testdb.New(t)
	ctx := context.Background()
	if err := rbac.EnsureDefaults(ctx, d); err != nil {
		t.Fatal(err)
	}
	idp := oidctest.New(t)
	pc := config.OIDCProvider{Name: "kc", DisplayName: "Keycloak", Issuer: idp.Issuer, ClientID: idp.ClientID, ClientSecretCredential: "x",
		GroupsClaim: "groups", UsernameClaim: "preferred_username", RedirectURL: "https://mmp.example.test:9443/auth/oidc/kc/callback", Sync: "keycloak",
		RequiredClaims: map[string][]string{"amr": {"hwk", "phr"}}, PhishingResistant: true}
	if mod != nil {
		mod(&pc)
	}
	p, err := oidc.NewProvider(pc, idp.ClientSecret)
	if err != nil {
		t.Fatal(err)
	}
	lg := log.New(io.Discard, "", 0)
	if testing.Verbose() {
		lg = log.New(os.Stderr, "oidc test: ", 0)
	}
	a := &authn.Service{DB: d}
	e := &env{t: t, ctx: ctx, d: d, idp: idp, auth: a, cfg: pc,
		svc: &oidc.Service{DB: d, Auth: a, Providers: []*oidc.Provider{p}, Log: lg},
		adm: &oidc.Admin{DB: d, Providers: []config.OIDCProvider{pc}, Log: lg}}
	idp.AddUser(&oidctest.User{Sub: "u-alice", Username: "alice", Groups: []string{"mmp-admins", "staff"}, Claims: map[string]any{"amr": []string{"pwd", "hwk"}}})
	idp.AddUser(&oidctest.User{Sub: "u-bob", Username: "bob", Groups: []string{"mmp-operators"}, Claims: map[string]any{"amr": []string{"hwk"}}})
	return e
}

// login runs a whole sign-in for sub; the browser's cookie holds the state unless cookie says otherwise.
func (e *env) login(sub string) (*oidc.Result, error) {
	e.t.Helper()
	return e.loginWith(sub, "", nil)
}

func (e *env) loginWith(sub, stepUser string, tamper func(cb url.Values, cookie *string)) (*oidc.Result, error) {
	e.t.Helper()
	e.idp.SignIn(sub)
	authURL, state, err := e.svc.Start(e.ctx, "kc", "/devices", stepUser)
	if err != nil {
		e.t.Fatal(err)
	}
	cb := e.idp.Login(e.t, authURL).Query()
	cookie := state
	if tamper != nil {
		tamper(cb, &cookie)
	}
	return e.svc.Finish(e.ctx, "kc", cb.Get("state"), cookie, cb.Get("code"), "192.0.2.1")
}

func (e *env) roles(uid string) []string {
	e.t.Helper()
	bs, err := rbac.Bindings(e.ctx, e.d, uid)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []string
	for _, b := range bs {
		out = append(out, b.Role+"/"+b.Source)
	}
	return out
}

func (e *env) audits(action string) int {
	var n int
	e.d.QueryRowContext(e.ctx, "SELECT COUNT(*) FROM audit_log WHERE action = ?", action).Scan(&n)
	return n
}

func refused(t *testing.T, what string, err error, want string) {
	t.Helper()
	var rf *oidc.Refused
	if !errors.As(err, &rf) {
		t.Fatalf("%s: want a refusal, got %v", what, err)
	}
	if !strings.Contains(rf.Reason, want) {
		t.Fatalf("%s: reason %q, want %q", what, rf.Reason, want)
	}
}

// Sign-in, provisioning, group → role, the session level, a removed group at the next sign-in, review_flag.
func TestLoginGroupsRecompute(t *testing.T) {
	e := newEnv(t, nil)
	if _, err := e.adm.AddMapping(e.ctx, "kc", "mmp-admins", "admin", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.adm.AddMapping(e.ctx, "kc", "mmp-operators", "operator", "test"); err != nil {
		t.Fatal(err)
	}
	r, err := e.login("u-alice")
	if err != nil {
		t.Fatal(err)
	}
	if r.User != "alice (kc)" || r.Level != "webauthn" || r.Next != "/devices" {
		t.Fatalf("result %+v", r)
	}
	se, err := e.auth.Lookup(e.ctx, r.Session)
	if err != nil || se.Client != "browser" || se.AuthLevel != "webauthn" || se.UserID != r.UserID {
		t.Fatalf("session %+v %v", se, err)
	}
	if got := e.roles(r.UserID); !slices.Equal(got, []string{"admin/oidc_group"}) {
		t.Fatalf("roles %v", got)
	}
	ok, _, _ := rbac.Allowed(e.ctx, e.d, r.UserID, rbac.ManageUsers, "", nil)
	if !ok {
		t.Fatal("admin via group not allowed manage-users")
	}
	// A direct binding next to the group one.
	if err := db.Tx(e.ctx, e.d, func(tx *sql.Tx) error {
		return rbac.BindChecked(e.ctx, tx, r.UserID, "operator", "test", e.svc.WebAuthnProviders())
	}); err != nil {
		t.Fatal(err)
	}
	// Second sign-in: same user, no new account.
	r2, err := e.login("u-alice")
	if err != nil || r2.UserID != r.UserID {
		t.Fatalf("second sign-in %+v %v", r2, err)
	}
	// The group goes: the group binding goes at the next sign-in, the direct one stays and the user gets review_flag.
	e.idp.SetGroups("u-alice", "staff")
	if _, err := e.login("u-alice"); err != nil {
		t.Fatal(err)
	}
	if got := e.roles(r.UserID); !slices.Equal(got, []string{"operator/direct"}) {
		t.Fatalf("after the group left: roles %v", got)
	}
	var flag bool
	e.d.QueryRowContext(e.ctx, "SELECT review_flag FROM users WHERE user_id = ?", r.UserID).Scan(&flag)
	if !flag {
		t.Fatal("no review_flag after a lost group with a direct binding")
	}
	if e.audits("auth.login") != 3 || e.audits("role_binding.add") != 2 || e.audits("role_binding.remove") != 1 || e.audits("user.create") != 1 {
		t.Fatalf("audit: login %d add %d remove %d create %d", e.audits("auth.login"), e.audits("role_binding.add"), e.audits("role_binding.remove"), e.audits("user.create"))
	}
	// Never linked to a local account of the same name, and never a password.
	if _, err := e.auth.CreateUser(e.ctx, "bob", false); err != nil {
		t.Fatal(err)
	}
	rb, err := e.login("u-bob")
	if err != nil || rb.User != "bob (kc)" {
		t.Fatalf("bob: %+v %v", rb, err)
	}
	if got := e.roles(rb.UserID); !slices.Equal(got, []string{"operator/oidc_group"}) {
		t.Fatalf("bob roles %v", got)
	}
}

// The negative cases of 8.1 and the brief: state and nonce, issuer, audience, expiry, signature, required claims,
// PKCE, replay, a disabled user.
func TestRefusals(t *testing.T) {
	e := newEnv(t, nil)
	refused(t, "wrong state cookie", ferr(e.loginWith("u-alice", "", func(cb url.Values, c *string) { *c = strings.Repeat("0", 64) })), "state doesn't match")
	refused(t, "no state cookie", ferr(e.loginWith("u-alice", "", func(cb url.Values, c *string) { *c = "" })), "state doesn't match")
	refused(t, "forged state", ferr(e.loginWith("u-alice", "", func(cb url.Values, c *string) {
		f := strings.Repeat("1", 64)
		cb.Set("state", f)
		*c = f
	})), "state unknown")
	// Replay of a finished callback.
	e.idp.SignIn("u-alice")
	authURL, state, _ := e.svc.Start(e.ctx, "kc", "/", "")
	cb := e.idp.Login(t, authURL).Query()
	if _, err := e.svc.Finish(e.ctx, "kc", cb.Get("state"), state, cb.Get("code"), "x"); err != nil {
		t.Fatal(err)
	}
	refused(t, "replay", ferr(e.svc.Finish(e.ctx, "kc", cb.Get("state"), state, cb.Get("code"), "x")), "state unknown, used")
	// Expired flow.
	refused(t, "expired flow", ferr(e.loginWith("u-alice", "", func(url.Values, *string) {
		e.svc.Now = func() time.Time { return time.Now().Add(11 * time.Minute) }
	})), "state unknown")
	e.svc.Now = nil
	for _, c := range []struct {
		name, want string
		mut        func(map[string]any)
	}{
		{"wrong nonce", "nonce", func(m map[string]any) { m["nonce"] = "other" }},
		{"missing nonce", "nonce", func(m map[string]any) { delete(m, "nonce") }},
		{"wrong issuer", "different provider", func(m map[string]any) { m["iss"] = "https://evil.example/realms/test" }},
		{"wrong audience", "audience", func(m map[string]any) { m["aud"] = "other-client" }},
		{"expired token", "expired", func(m map[string]any) { m["exp"] = time.Now().Add(-time.Minute).Unix() }},
		{"missing required claim", "required claim amr", func(m map[string]any) { delete(m, "amr") }},
		{"required claim without the value", "required claim amr", func(m map[string]any) { m["amr"] = []string{"pwd", "otp"} }},
		{"groups not a list", "groups claim", func(m map[string]any) { m["groups"] = map[string]any{"a": 1} }},
	} {
		e.idp.Mutate = c.mut
		refused(t, c.name, ferr(e.login("u-alice")), c.want)
	}
	e.idp.OtherKey = true
	refused(t, "signature by a key not in the JWKS", ferr(e.login("u-alice")), "ID token")
	// PKCE: a code redeemed for another flow's verifier fails at the provider.
	e.idp.SignIn("u-alice")
	a1, s1, _ := e.svc.Start(e.ctx, "kc", "/", "")
	_, s2, _ := e.svc.Start(e.ctx, "kc", "/", "")
	cb1 := e.idp.Login(t, a1).Query()
	refused(t, "code with another flow's verifier", ferr(e.svc.Finish(e.ctx, "kc", s2, s2, cb1.Get("code"), "x")), "code exchange")
	_ = s1
	// A disabled user can't sign in.
	r, err := e.login("u-alice")
	if err != nil {
		t.Fatal(err)
	}
	e.d.ExecContext(e.ctx, "UPDATE users SET state = 'disabled' WHERE user_id = ?", r.UserID)
	refused(t, "disabled user", ferr(e.login("u-alice")), "is disabled")
	if e.audits("auth.login_failed") < 14 {
		t.Fatalf("refusals audited: %d", e.audits("auth.login_failed"))
	}
}

func ferr(_ *oidc.Result, err error) error { return err }

// A provider without phishing-resistant required claims: totp-level sessions, no step-up roles by mapping, binding
// or recompute, and no step-up through it.
func TestTOTPLevelProvider(t *testing.T) {
	e := newEnv(t, func(p *config.OIDCProvider) { p.RequiredClaims, p.PhishingResistant = nil, false })
	if _, err := e.adm.AddMapping(e.ctx, "kc", "mmp-admins", "admin", "test"); !errors.Is(err, rbac.ErrNeedsWebAuthn) {
		t.Fatalf("admin mapping for a totp provider: %v", err)
	}
	if _, err := e.adm.AddMapping(e.ctx, "kc", "mmp-admins", "approver", "test"); !errors.Is(err, rbac.ErrNeedsWebAuthn) {
		t.Fatalf("approver mapping for a totp provider: %v", err)
	}
	if _, err := e.adm.AddMapping(e.ctx, "kc", "mmp-admins", "operator", "test"); err != nil {
		t.Fatal(err)
	}
	// A mapping made while the provider was phishing-resistant is skipped once it isn't.
	e.d.ExecContext(e.ctx, "INSERT INTO oidc_group_mappings (provider, group_id, role_id, created_by, created_at) VALUES ('kc', 'staff', 'admin', 't', NOW(6))")
	r, err := e.login("u-alice")
	if err != nil {
		t.Fatal(err)
	}
	if r.Level != "totp" {
		t.Fatalf("level %s", r.Level)
	}
	se, _ := e.auth.Lookup(e.ctx, r.Session)
	if se.StepUp(time.Now().Unix()) {
		t.Fatal("a totp-level session passes step-up")
	}
	if got := e.roles(r.UserID); !slices.Equal(got, []string{"operator/oidc_group"}) {
		t.Fatalf("roles %v", got)
	}
	err = db.Tx(e.ctx, e.d, func(tx *sql.Tx) error {
		return rbac.BindChecked(e.ctx, tx, r.UserID, "approver", "test", e.svc.WebAuthnProviders())
	})
	if !errors.Is(err, rbac.ErrNeedsWebAuthn) {
		t.Fatalf("direct approver binding for a totp-level user: %v", err)
	}
	refused(t, "step-up via a totp provider", ferr(e.loginWith("u-alice", r.UserID, nil)), "isn't phishing-resistant")
}

// Step-up: a fresh sign-in (prompt=login, max_age=300) of the same user with a recent auth_time.
func TestStepUp(t *testing.T) {
	e := newEnv(t, nil)
	r, err := e.login("u-alice")
	if err != nil {
		t.Fatal(err)
	}
	s2, err := e.loginWith("u-alice", r.UserID, nil)
	if err != nil || !s2.StepUp {
		t.Fatalf("step-up %+v %v", s2, err)
	}
	if e.idp.LastAuth.Get("prompt") != "login" || e.idp.LastAuth.Get("max_age") != "300" {
		t.Fatalf("step-up request %v", e.idp.LastAuth)
	}
	// N335, the Entra shape seen on 25 Nov: exp = auth_time + max_age. With max_age=300 the step-up token is valid.
	e.idp.ExpFromMaxAge = true
	if s3, err := e.loginWith("u-alice", r.UserID, nil); err != nil || !s3.StepUp {
		t.Fatalf("step-up with exp = auth_time + max_age: %+v %v", s3, err)
	}
	e.idp.ExpFromMaxAge = false
	// Clock skew: an exp 10 s in the past is within the leeway; 60 s isn't.
	e.idp.Mutate = func(m map[string]any) { m["exp"] = time.Now().Add(-10 * time.Second).Unix() }
	if _, err := e.loginWith("u-alice", r.UserID, nil); err != nil {
		t.Fatalf("exp 10 s ago: %v", err)
	}
	e.idp.Mutate = func(m map[string]any) { m["exp"] = time.Now().Add(-60 * time.Second).Unix() }
	refused(t, "exp 60 s ago", ferr(e.loginWith("u-alice", r.UserID, nil)), "expired")
	e.idp.AuthTime = time.Now().Add(-10 * time.Minute).Unix()
	refused(t, "stale auth_time", ferr(e.loginWith("u-alice", r.UserID, nil)), "auth_time")
	e.idp.AuthTime = 0
	refused(t, "another user", ferr(e.loginWith("u-bob", r.UserID, nil)), "another user")
}

// The sync (Keycloak admin API in the fake) removes a binding whose group is gone, mapping changes apply at once,
// and users unseen for 90 days are disabled.
func TestSyncMappingsStale(t *testing.T) {
	e := newEnv(t, nil)
	r, err := e.login("u-bob")
	if err != nil {
		t.Fatal(err)
	}
	if len(e.roles(r.UserID)) != 0 {
		t.Fatal("roles without a mapping")
	}
	cs, err := e.adm.AddMapping(e.ctx, "kc", "mmp-operators", "operator", "test")
	if err != nil || len(cs) != 1 || cs[0].Op != "add" {
		t.Fatalf("mapping add applies at once: %v %v", cs, err)
	}
	e.idp.SetGroups("u-bob")
	res := e.svc.Sync(e.ctx)
	if len(res) != 1 || res[0].Err != nil || res[0].Changes != 1 {
		t.Fatalf("sync %+v", res)
	}
	if len(e.roles(r.UserID)) != 0 {
		t.Fatalf("binding left after sync: %v", e.roles(r.UserID))
	}
	e.idp.SetGroups("u-bob", "mmp-operators")
	e.svc.Sync(e.ctx)
	if got := e.roles(r.UserID); !slices.Equal(got, []string{"operator/oidc_group"}) {
		t.Fatalf("after sync re-add %v", got)
	}
	if _, err := e.adm.RemoveMapping(e.ctx, "kc", "mmp-operators", "operator", "test"); err != nil {
		t.Fatal(err)
	}
	if len(e.roles(r.UserID)) != 0 {
		t.Fatal("mapping removal didn't apply at once")
	}
	// A user deleted at the provider loses its group bindings at the sync.
	e.adm.AddMapping(e.ctx, "kc", "mmp-operators", "operator", "test")
	e.idp.AddUser(&oidctest.User{Sub: "u-bob", Username: "bob", Disabled: true, Groups: []string{"mmp-operators"}})
	e.svc.Sync(e.ctx)
	if len(e.roles(r.UserID)) != 0 {
		t.Fatal("disabled provider user kept its group binding")
	}
	// 90 days unseen: disabled, sessions gone; local users untouched.
	local, _ := e.auth.CreateUser(e.ctx, "local", false)
	e.d.ExecContext(e.ctx, "UPDATE users SET last_seen_at = NOW(6) - INTERVAL 91 DAY")
	n, err := oidc.DisableStale(e.ctx, e.d, time.Now())
	if err != nil || n != 1 {
		t.Fatalf("stale: %d %v", n, err)
	}
	var st string
	e.d.QueryRowContext(e.ctx, "SELECT state FROM users WHERE user_id = ?", local.ID).Scan(&st)
	if st != "active" {
		t.Fatal("a local user was disabled")
	}
	if _, err := e.auth.Lookup(e.ctx, r.Session); err == nil {
		t.Fatal("session of a disabled user still valid")
	}
}

// Entra: the groups overage is resolved through Graph (membership of the mapped groups).
func TestEntraOverage(t *testing.T) {
	e := newEnv(t, func(p *config.OIDCProvider) { p.Sync = "entra" })
	graph := newGraph(t, map[string][]string{"g-ops": {"oid-bob"}})
	old := oidc.GraphBase
	oidc.GraphBase = graph
	t.Cleanup(func() { oidc.GraphBase = old })
	e.adm.AddMapping(e.ctx, "kc", "g-ops", "operator", "test")
	e.idp.AddUser(&oidctest.User{Sub: "pairwise-bob", Username: "bob@contoso", Claims: map[string]any{"amr": []string{"hwk"}, "oid": "oid-bob",
		"_claim_names":   map[string]any{"groups": "src1"},
		"_claim_sources": map[string]any{"src1": map[string]any{"endpoint": "https://graph.windows.net/t/users/oid-bob/getMemberObjects"}}}})
	e.idp.Mutate = func(m map[string]any) { delete(m, "groups") }
	r, err := e.login("pairwise-bob")
	if err != nil {
		t.Fatal(err)
	}
	if got := e.roles(r.UserID); !slices.Equal(got, []string{"operator/oidc_group"}) {
		t.Fatalf("overage roles %v", got)
	}
}

// newGraph is a fake Microsoft Graph: /groups/{id}/transitiveMembers/microsoft.graph.user, two pages per group.
func newGraph(t *testing.T, members map[string][]string) string {
	m := http.NewServeMux()
	var base string
	m.HandleFunc("GET /groups/{id}/transitiveMembers/microsoft.graph.user", func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer app-") {
			http.Error(w, "unauthorized", 401)
			return
		}
		ms, ok := members[r.PathValue("id")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		page := map[string]any{"value": []map[string]string{{"id": "someone-else"}}}
		if r.URL.Query().Get("page") == "2" {
			var v []map[string]string
			for _, id := range ms {
				v = append(v, map[string]string{"id": id})
			}
			page = map[string]any{"value": v}
		} else {
			page["@odata.nextLink"] = base + r.URL.Path + "?page=2"
		}
		json.NewEncoder(w).Encode(page)
	})
	srv := httptest.NewServer(m)
	t.Cleanup(srv.Close)
	base = srv.URL
	return srv.URL
}

// N328, the Entra shape: the claims request asks for the authentication context c1 (acrs); the provider is
// phishing-resistant only through required_claims acrs = c1. A sign-in that satisfies c1 is webauthn level; one that
// doesn't (or a provider config without the claims request) is refused; step-up sends the claims request again.
func TestEntraAuthContext(t *testing.T) {
	const cr = `{"id_token":{"acrs":{"essential":true,"values":["c1"]}}}`
	e := newEnv(t, func(p *config.OIDCProvider) {
		p.Sync, p.ClaimsRequest, p.RequiredClaims = "", json.RawMessage(cr), map[string][]string{"acrs": {"c1"}}
	})
	e.idp.AddUser(&oidctest.User{Sub: "pw-ada", Username: "ada@contoso", Groups: []string{"mmp-admins"}, Contexts: []string{"c1"}})
	e.idp.AddUser(&oidctest.User{Sub: "pw-eve", Username: "eve@contoso", Groups: []string{"mmp-admins"}})
	if _, err := e.adm.AddMapping(e.ctx, "kc", "mmp-admins", "admin", "test"); err != nil {
		t.Fatal(err)
	}
	r, err := e.login("pw-ada")
	if err != nil {
		t.Fatal(err)
	}
	if got := e.idp.LastAuth.Get("claims"); got != cr {
		t.Fatalf("claims request %q", got)
	}
	if r.Level != "webauthn" || !slices.Equal(e.roles(r.UserID), []string{"admin/oidc_group"}) {
		t.Fatalf("%+v %v", r, e.roles(r.UserID))
	}
	refused(t, "context not satisfied", ferr(e.login("pw-eve")), "required claim acrs")
	e.idp.Mutate = func(m map[string]any) { m["acrs"] = []string{"c2"} }
	refused(t, "another context", ferr(e.login("pw-ada")), "required claim acrs")
	// Step-up: prompt=login, max_age=300 and the claims request again.
	s, err := e.loginWith("pw-ada", r.UserID, nil)
	if err != nil || !s.StepUp {
		t.Fatalf("step-up %+v %v", s, err)
	}
	if q := e.idp.LastAuth; q.Get("claims") != cr || q.Get("prompt") != "login" || q.Get("max_age") != "300" {
		t.Fatalf("step-up request %v", q)
	}
	// Without the claims request Entra sends no acrs: refused.
	e2 := newEnv(t, func(p *config.OIDCProvider) { p.Sync, p.RequiredClaims = "", map[string][]string{"acrs": {"c1"}} })
	e2.idp.AddUser(&oidctest.User{Sub: "pw-ada", Username: "ada@contoso", Contexts: []string{"c1"}})
	if e2.idp.LastAuth.Get("claims") != "" {
		t.Fatal("claims sent without config")
	}
	refused(t, "no claims request", ferr(e2.login("pw-ada")), "required claim acrs")
}

// prompt (config): sent with every sign-in; a step-up still asks prompt=login with max_age=300.
func TestPrompt(t *testing.T) {
	e := newEnv(t, func(p *config.OIDCProvider) { p.Prompt = "select_account" })
	r, err := e.login("u-alice")
	if err != nil || e.idp.LastAuth.Get("prompt") != "select_account" {
		t.Fatalf("prompt %v %v", e.idp.LastAuth, err)
	}
	if _, err := e.loginWith("u-alice", r.UserID, nil); err != nil || e.idp.LastAuth.Get("prompt") != "login" || e.idp.LastAuth.Get("max_age") != "300" {
		t.Fatalf("step-up %v %v", e.idp.LastAuth, err)
	}
	e2 := newEnv(t, nil)
	if _, err := e2.login("u-alice"); err != nil || e2.idp.LastAuth.Has("prompt") {
		t.Fatalf("default prompt %v %v", e2.idp.LastAuth, err)
	}
}

// N335: the failure page says what failed in plain words.
func TestRefusedMessage(t *testing.T) {
	for reason, want := range map[string]string{
		"step-up without a fresh sign-in at the provider (auth_time)":          "older than 5 minutes",
		"required claim acrs missing or not one of [c1]":                       "authentication context ([c1])",
		"required claim amr missing or not one of [hwk]":                       "amr missing or not one of [hwk]",
		"ID token: expired at 2026-11-25T19:32:49Z (now …)":                    "had already expired",
		"ID token: oidc: token is expired (Token Expiry: 2026-11-25 20:32:49)": "had already expired",
		"state unknown, used or expired":                                       "already used, has expired",
		"step-up signed in as another user":                                    "different user",
		"user dave (entra) is disabled":                                       "disabled in MMP",
		"something else":                                                       "The sign-in was refused.",
	} {
		if got := (&oidc.Refused{Reason: reason, Provider: "Entra"}).Message(); !strings.Contains(got, want) {
			t.Errorf("%q: %q, want %q", reason, got, want)
		}
	}
}

// N330: a removed provider is purged (mappings, users, their bindings and sessions; audit rows stay), only after it
// left the config. Registration codes can be listed and revoked (audited).
func TestPurgeAndRevokeCode(t *testing.T) {
	e := newEnv(t, nil)
	e.adm.AddMapping(e.ctx, "kc", "mmp-admins", "admin", "test")
	r, err := e.login("u-alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.adm.Purge(e.ctx, "kc", "test"); err == nil {
		t.Fatal("purge of a configured provider")
	}
	gone := &oidc.Admin{DB: e.d}
	users, maps, err := gone.Purge(e.ctx, "kc", "admin:root")
	if err != nil || users != 1 || maps != 1 {
		t.Fatalf("purge: %d %d %v", users, maps, err)
	}
	var n int
	e.d.QueryRow("SELECT COUNT(*) FROM users WHERE user_id = ?", r.UserID).Scan(&n)
	if n != 0 || len(e.roles(r.UserID)) != 0 {
		t.Fatal("user or bindings left")
	}
	if _, err := e.auth.Lookup(e.ctx, r.Session); err == nil {
		t.Fatal("session left")
	}
	if e.audits("auth.login") != 1 || e.audits("user.delete") != 1 {
		t.Fatalf("audit: login %d delete %d", e.audits("auth.login"), e.audits("user.delete"))
	}
	// Codes.
	u, _ := e.auth.CreateUser(e.ctx, "ada", false)
	if _, err := e.auth.RegistrationCode(e.ctx, u.ID, "both", "user:dave"); err != nil {
		t.Fatal(err)
	}
	cs, err := e.auth.OpenCodes(e.ctx)
	if err != nil || len(cs) != 1 || cs[0].User != "ada" || cs[0].Purpose != "both" {
		t.Fatalf("open codes %+v %v", cs, err)
	}
	if _, err := e.auth.RevokeCode(e.ctx, cs[0].HashPrefix[:4], "admin:root"); err == nil {
		t.Fatal("revoke with a 4-character prefix")
	}
	c, err := e.auth.RevokeCode(e.ctx, cs[0].HashPrefix, "admin:root")
	if err != nil || c.CreatedBy != "user:dave" {
		t.Fatalf("revoke %+v %v", c, err)
	}
	if cs, _ := e.auth.OpenCodes(e.ctx); len(cs) != 0 {
		t.Fatal("code still open")
	}
	if _, err := e.auth.RevokeCode(e.ctx, c.HashPrefix, "admin:root"); err == nil {
		t.Fatal("second revoke")
	}
	if e.audits("user.registration_code_revoked") != 1 {
		t.Fatal("revoke not audited")
	}
}
