// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package oidctest is a fake OIDC provider for tests: discovery, JWKS, an authorization endpoint that signs the
// chosen user in at once, a token endpoint that checks the client secret and PKCE (S256) and signs an RS256 ID
// token, the client-credentials grant, and the Keycloak admin endpoints the group sync reads. Hooks change the next
// token (issuer, audience, expiry, nonce, claims, signing key) for the negative tests. A claims request for acrs is
// answered as Entra does: the requested authentication contexts the user's sign-in satisfies.
package oidctest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// User is a user of the fake provider.
type User struct {
	Sub, Username string
	Groups        []string
	Claims        map[string]any // extra claims (amr, oid, …)
	Disabled      bool
	// Contexts are the Entra authentication contexts this user's sign-in satisfies: a claims request for acrs
	// (id_token.acrs.values) gets the requested ones that are in Contexts as the acrs claim.
	Contexts []string
}

// Provider is the fake.
type Provider struct {
	Srv          *httptest.Server
	Issuer       string // Srv.URL + "/realms/test"
	ClientID     string
	ClientSecret string

	mu    sync.Mutex
	key   *rsa.PrivateKey
	other *rsa.PrivateKey // a key not in the JWKS
	users map[string]*User
	next  string // the user the authorization endpoint signs in
	codes map[string]codeGrant
	// Mutate changes the claims of the next ID token (then resets); OtherKey signs it with a key not in the JWKS.
	Mutate   func(map[string]any)
	OtherKey bool
	// AuthTime is the auth_time of the tokens (0 = now); AuthTimeFunc, when set, decides it from the request's
	// prompt instead.
	AuthTime     int64
	AuthTimeFunc func(prompt string) int64
	// ExpFromMaxAge mimics Entra (N335): a request with max_age gets an ID token whose exp is auth_time + max_age
	// (so max_age=0 yields a token that has expired on arrival).
	ExpFromMaxAge bool
	// LastAuth is the last authorization request's query, LastLogout the last end-session request's.
	LastAuth, LastLogout url.Values
	// NoEndSession leaves end_session_endpoint out of the discovery document (set before the first sign-in).
	NoEndSession bool
}

type codeGrant struct {
	user, nonce, challenge, redirect, claims, maxAge, prompt string
}

// New starts a fake provider.
func New(t testing.TB) *Provider {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	o, _ := rsa.GenerateKey(rand.Reader, 2048)
	p := &Provider{ClientID: "mmp", ClientSecret: "s3cret", key: k, other: o, users: map[string]*User{}, codes: map[string]codeGrant{}}
	m := http.NewServeMux()
	m.HandleFunc("GET /realms/test/.well-known/openid-configuration", p.discovery)
	m.HandleFunc("GET /realms/test/jwks", p.jwks)
	m.HandleFunc("GET /realms/test/authorize", p.authorize)
	m.HandleFunc("POST /realms/test/token", p.token)
	m.HandleFunc("GET /realms/test/logout", p.logout)
	m.HandleFunc("GET /admin/realms/test/users/{id}", p.adminUser)
	m.HandleFunc("GET /admin/realms/test/users/{id}/groups", p.adminGroups)
	p.Srv = httptest.NewServer(m)
	p.Issuer = p.Srv.URL + "/realms/test"
	t.Cleanup(p.Srv.Close)
	return p
}

// AddUser adds or replaces a user.
func (p *Provider) AddUser(u *User) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.users[u.Sub] = u
}

// SetGroups changes a user's groups.
func (p *Provider) SetGroups(sub string, groups ...string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.users[sub].Groups = groups
}

// SignIn makes the authorization endpoint sign this user in next.
func (p *Provider) SignIn(sub string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.next = sub
}

func (p *Provider) discovery(w http.ResponseWriter, r *http.Request) {
	d := map[string]any{"issuer": p.Issuer, "authorization_endpoint": p.Issuer + "/authorize",
		"token_endpoint": p.Issuer + "/token", "jwks_uri": p.Issuer + "/jwks", "id_token_signing_alg_values_supported": []string{"RS256"},
		"response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"}}
	if !p.NoEndSession {
		d["end_session_endpoint"] = p.Issuer + "/logout"
	}
	json.NewEncoder(w).Encode(d)
}

func (p *Provider) logout(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	p.LastLogout = r.URL.Query()
	p.mu.Unlock()
	if u := r.URL.Query().Get("post_logout_redirect_uri"); u != "" {
		http.Redirect(w, r, u+"?state="+url.QueryEscape(r.URL.Query().Get("state")), http.StatusFound)
		return
	}
	w.Write([]byte("signed out"))
}

func (p *Provider) jwks(w http.ResponseWriter, r *http.Request) {
	json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &p.key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
}

func rnd() string { b := make([]byte, 16); rand.Read(b); return hex.EncodeToString(b) }

func (p *Provider) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	p.mu.Lock()
	p.LastAuth = q
	user := p.next
	p.mu.Unlock()
	if q.Get("client_id") != p.ClientID || q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
		http.Error(w, "bad authorization request", http.StatusBadRequest)
		return
	}
	if user == "" {
		http.Redirect(w, r, q.Get("redirect_uri")+"?error=access_denied&state="+url.QueryEscape(q.Get("state")), http.StatusFound)
		return
	}
	code := rnd()
	p.mu.Lock()
	p.codes[code] = codeGrant{user: user, nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri"), claims: q.Get("claims"),
		maxAge: q.Get("max_age"), prompt: q.Get("prompt")}
	p.mu.Unlock()
	http.Redirect(w, r, q.Get("redirect_uri")+"?code="+code+"&state="+url.QueryEscape(q.Get("state")), http.StatusFound)
}

func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	id, sec, ok := r.BasicAuth()
	if !ok {
		id, sec = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	if id != p.ClientID || sec != p.ClientSecret {
		http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if r.PostForm.Get("grant_type") == "client_credentials" {
		json.NewEncoder(w).Encode(map[string]any{"access_token": "app-" + rnd(), "token_type": "Bearer", "expires_in": 300})
		return
	}
	p.mu.Lock()
	g, ok := p.codes[r.PostForm.Get("code")]
	delete(p.codes, r.PostForm.Get("code"))
	u := p.users[g.user]
	mut, other := p.Mutate, p.OtherKey
	p.Mutate, p.OtherKey = nil, false
	authTime := p.AuthTime
	if p.AuthTimeFunc != nil {
		authTime = p.AuthTimeFunc(g.prompt)
	}
	expFromMaxAge := p.ExpFromMaxAge
	p.mu.Unlock()
	h := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if !ok || u == nil || base64.RawURLEncoding.EncodeToString(h[:]) != g.challenge || r.PostForm.Get("redirect_uri") != g.redirect {
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(`{"error":"invalid_grant"}`))
		return
	}
	now := time.Now().Unix()
	if authTime == 0 {
		authTime = now
	}
	c := map[string]any{"iss": p.Issuer, "aud": p.ClientID, "sub": u.Sub, "exp": now + 300, "iat": now, "nonce": g.nonce,
		"preferred_username": u.Username, "groups": u.Groups, "auth_time": authTime}
	if expFromMaxAge && g.maxAge != "" {
		var ma int64
		fmt.Sscan(g.maxAge, &ma)
		c["exp"] = authTime + ma
	}
	for k, v := range u.Claims {
		c[k] = v
	}
	if g.claims != "" {
		var req struct {
			IDToken map[string]struct {
				Values []string `json:"values"`
			} `json:"id_token"`
		}
		if json.Unmarshal([]byte(g.claims), &req) == nil {
			var acrs []string
			for _, v := range req.IDToken["acrs"].Values {
				for _, have := range u.Contexts {
					if v == have {
						acrs = append(acrs, v)
					}
				}
			}
			if len(acrs) > 0 {
				c["acrs"] = acrs
			}
		}
	}
	if mut != nil {
		mut(c)
	}
	key := p.key
	if other {
		key = p.other
	}
	sg, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	raw, _ := json.Marshal(c)
	jws, err := sg.Sign(raw)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	tok, _ := jws.CompactSerialize()
	json.NewEncoder(w).Encode(map[string]any{"access_token": "at-" + rnd(), "token_type": "Bearer", "expires_in": 300, "id_token": tok})
}

func (p *Provider) adminUser(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer app-") {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	p.mu.Lock()
	u := p.users[r.PathValue("id")]
	p.mu.Unlock()
	if u == nil {
		http.NotFound(w, r)
		return
	}
	json.NewEncoder(w).Encode(map[string]any{"id": u.Sub, "username": u.Username, "enabled": !u.Disabled})
}

func (p *Provider) adminGroups(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer app-") {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	p.mu.Lock()
	u := p.users[r.PathValue("id")]
	p.mu.Unlock()
	if u == nil {
		http.NotFound(w, r)
		return
	}
	var out []map[string]string
	for _, g := range u.Groups {
		out = append(out, map[string]string{"id": "id-" + g, "name": g, "path": "/" + g})
	}
	json.NewEncoder(w).Encode(out)
}

// Login drives the authorization endpoint for an authorization URL (as the browser would) and returns the
// callback URL the provider redirects to.
func (p *Provider) Login(t testing.TB, authURL string) *url.URL {
	t.Helper()
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize: %s", resp.Status)
	}
	u, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return u
}
