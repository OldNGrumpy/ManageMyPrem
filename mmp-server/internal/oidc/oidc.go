// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package oidc is OIDC sign-in to the GUI (LLD Server 8.1, 8.2; HLD/Design 4.1, Q24): the authorization code flow
// with PKCE (S256), state and nonce, the ID token checked with coreos/go-oidc against the provider's JWKS (signature,
// issuer, audience, expiry), and per provider required claims (e.g. acrs, amr, acr), optionally asked for with the
// OIDC claims request parameter (claims_request: Entra's authentication context, N328). Several providers can be configured;
// local WebAuthn accounts always work next to them.
//
// What OIDC never does: approve. An approval is a WebAuthn signature by an approver key listed in POLICY, so an OIDC
// session alone can't approve; there is no password path. A session gets auth_level webauthn only when the
// provider's required claims assert phishing-resistant MFA (config phishing_resistant), else totp, and a totp-level
// account can't hold roles with step-up actions (rbac.StepUpActions; enforced when group mappings and bindings are
// made and again at every recompute). Step-up for an OIDC session is a fresh sign-in at the provider (prompt=login,
// max_age=300) whose auth_time is within 5 minutes (N335: Entra answers max_age=0 with an ID token that expires at once).
//
// Users are provisioned at their first sign-in (users.kind oidc, display name "<username> (<provider>)", no roles
// but those its groups map to; N315); OIDC identities are never linked to local accounts. Group-derived bindings
// (role_bindings.source oidc_group) are recomputed at every sign-in, in the 6-hourly sync (Microsoft Graph for
// Entra, the admin REST API for Keycloak) and when a mapping changes; direct bindings stay, but the user gets
// review_flag when it loses a mapped group. OIDC users unseen for 90 days are disabled.
package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"mmp/common/ids"
	"mmp/server/internal/audit"
	"mmp/server/internal/authn"
	"mmp/server/internal/config"
	"mmp/server/internal/db"
	"mmp/server/internal/rbac"
	"mmp/server/internal/secrets"
)

const (
	// FlowTTL is how long a started sign-in waits for the provider's redirect back (typing a password and MFA).
	FlowTTL = 600
	// SyncInterval is the group sync of 8.1.
	SyncInterval = 6 * time.Hour
	// ExpiryLeeway is the clock-skew allowance on the ID token's exp (N335).
	ExpiryLeeway = 30 * time.Second
	// StaleAfter: OIDC users unseen this long are disabled (8.1).
	StaleAfter = 90 * 24 * time.Hour
)

// Provider is one configured provider. Discovery happens at first use and is retried while it fails, so the
// server starts while the provider is down.
type Provider struct {
	Cfg    config.OIDCProvider
	secret string
	client *http.Client

	mu sync.Mutex
	op *gooidc.Provider
	vf *gooidc.IDTokenVerifier
}

// NewProvider prepares a provider with its client secret.
func NewProvider(c config.OIDCProvider, secret string) (*Provider, error) {
	u, err := url.Parse(c.Issuer)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("oidc %s: bad issuer %q", c.Name, c.Issuer)
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1")) {
		return nil, fmt.Errorf("oidc %s: the issuer must be https", c.Name)
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if c.CAFile != "" {
		pem, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, fmt.Errorf("oidc %s: ca_file: %w", c.Name, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("oidc %s: ca_file has no certificate", c.Name)
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &Provider{Cfg: c, secret: secret, client: &http.Client{Transport: tr, Timeout: 20 * time.Second}}, nil
}

func (p *Provider) ctx(ctx context.Context) context.Context {
	ctx = gooidc.ClientContext(ctx, p.client)
	return context.WithValue(ctx, oauth2.HTTPClient, p.client)
}

// discover returns the provider's metadata and the ID token verifier (JWKS cached by go-oidc).
func (p *Provider) discover() (*gooidc.Provider, *gooidc.IDTokenVerifier, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.op != nil {
		return p.op, p.vf, nil
	}
	ctx, cancel := context.WithTimeout(p.ctx(context.Background()), 20*time.Second)
	defer cancel()
	op, err := gooidc.NewProvider(ctx, p.Cfg.Issuer)
	if err != nil {
		return nil, nil, fmt.Errorf("oidc %s: discovery: %w", p.Cfg.Name, err)
	}
	p.op = op
	p.vf = op.VerifierContext(p.ctx(context.Background()), &gooidc.Config{ClientID: p.Cfg.ClientID, SkipExpiryCheck: true}) // checked in Verify, with leeway
	return p.op, p.vf, nil
}

func (p *Provider) oauth(op *gooidc.Provider) *oauth2.Config {
	return &oauth2.Config{ClientID: p.Cfg.ClientID, ClientSecret: p.secret, Endpoint: op.Endpoint(), RedirectURL: p.Cfg.RedirectURL,
		Scopes: []string{gooidc.ScopeOpenID, "profile", "email"}}
}

// LoadSecret reads a systemd credential: $CREDENTIALS_DIRECTORY/<name> inside a unit with LoadCredential= or
// LoadCredentialEncrypted= or ImportCredential=; outside one (mmp-admin as root), /etc/credstore.encrypted/<name>
// (ImportCredential= wants the bare name; <name>.cred is accepted too) through systemd-creds decrypt, or
// /etc/credstore/<name>.
func LoadSecret(name string) (string, error) {
	b, err := secrets.Read(name)
	if err != nil {
		return "", fmt.Errorf("oidc: %w", err)
	}
	defer secrets.Clear(b)
	return strings.TrimSpace(string(b)), nil
}

// Service holds the providers.
type Service struct {
	DB        *sql.DB
	Auth      *authn.Service
	Providers []*Provider
	Now       func() time.Time
	Log       *log.Logger
}

// New loads the providers of the config, their secrets from systemd credentials. A provider whose secret can't be
// read is left out with a log line, so local sign-in keeps working.
func New(cfgs []config.OIDCProvider, d *sql.DB, a *authn.Service, logger *log.Logger) *Service {
	s := &Service{DB: d, Auth: a, Log: logger}
	for _, c := range cfgs {
		sec, err := LoadSecret(c.ClientSecretCredential)
		if err == nil {
			var p *Provider
			if p, err = NewProvider(c, sec); err == nil {
				s.Providers = append(s.Providers, p)
				continue
			}
		}
		logger.Printf("oidc: provider %s off: %v", c.Name, err)
	}
	return s
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Provider returns a configured provider by name.
func (s *Service) Provider(name string) *Provider {
	if s == nil {
		return nil
	}
	for _, p := range s.Providers {
		if p.Cfg.Name == name {
			return p
		}
	}
	return nil
}

// WebAuthnProviders are the providers whose sessions reach the webauthn level.
func (s *Service) WebAuthnProviders() []string {
	return WebAuthnProviders(s.configs())
}

func (s *Service) configs() []config.OIDCProvider {
	var out []config.OIDCProvider
	for _, p := range s.Providers {
		out = append(out, p.Cfg)
	}
	return out
}

// WebAuthnProviders lists the names of the phishing-resistant providers of a config.
func WebAuthnProviders(cfgs []config.OIDCProvider) []string {
	var out []string
	for _, c := range cfgs {
		if c.PhishingResistant {
			out = append(out, c.Name)
		}
	}
	return out
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func stateKey(state string) []byte { h := sha256.Sum256([]byte(state)); return h[:] }

type flow struct {
	Provider string `json:"provider"`
	Nonce    string `json:"nonce"`
	Verifier string `json:"verifier"`
	Next     string `json:"next"`
	// Replace is the key of the session a step-up replaces: the provider's redirect back is cross-site, so the
	// SameSite=Strict session cookie doesn't come with it (N335).
	Replace string `json:"replace,omitempty"`
}

// Start begins a sign-in: it stores the flow (auth_challenges, purpose oidc, keyed by the state's hash, single use,
// 10 minutes) and returns the provider's authorization URL and the state, which the GUI also puts in a cookie so
// only the browser that started the flow can finish it. stepUpUser: the signed-in user asking for step-up (the
// provider is asked for a fresh sign-in), else "".
func (s *Service) Start(ctx context.Context, name, next, stepUpUser string) (string, string, error) {
	return s.StartReplacing(ctx, name, next, stepUpUser, "")
}

// StartReplacing is Start for a step-up that replaces the session with key replace (authn.SessionKey) on success.
func (s *Service) StartReplacing(ctx context.Context, name, next, stepUpUser, replace string) (string, string, error) {
	p := s.Provider(name)
	if p == nil {
		return "", "", fmt.Errorf("oidc: no provider %q", name)
	}
	op, _, err := p.discover()
	if err != nil {
		return "", "", err
	}
	f := flow{Provider: name, Nonce: randHex(16), Verifier: oauth2.GenerateVerifier(), Next: next}
	if stepUpUser != "" {
		f.Replace = replace
	}
	state := randHex(32)
	data, _ := json.Marshal(f)
	var uid any
	if stepUpUser != "" {
		uid = stepUpUser
	}
	if _, err := s.DB.ExecContext(ctx, `INSERT INTO auth_challenges (challenge_id, purpose, user_id, nonce, data, expires_at)
		VALUES (?, 'oidc', ?, ?, ?, ?)`, ids.NewUUIDv7(), uid, stateKey(state), data, s.now().Unix()+FlowTTL); err != nil {
		return "", "", err
	}
	opts := []oauth2.AuthCodeOption{gooidc.Nonce(f.Nonce), oauth2.S256ChallengeOption(f.Verifier)}
	if len(p.Cfg.ClaimsRequest) > 0 { // N328: e.g. Entra acrs; sent again with a step-up
		opts = append(opts, oauth2.SetAuthURLParam("claims", string(p.Cfg.ClaimsRequest)))
	}
	if stepUpUser != "" {
		// prompt=login forces the fresh sign-in; max_age makes auth_time mandatory (OIDC Core 3.1.2.1). Not 0: Entra
		// then issues an ID token whose exp is its auth_time, already expired when it arrives (N335).
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "login"), oauth2.SetAuthURLParam("max_age", strconv.Itoa(authn.StepUpWindow)))
	} else if p.Cfg.Prompt != "" { // config prompt, e.g. login: re-authenticate at every sign-in
		opts = append(opts, oauth2.SetAuthURLParam("prompt", p.Cfg.Prompt))
	}
	return p.oauth(op).AuthCodeURL(state, opts...), state, nil
}

// EndSessionURL is the provider's RP-initiated logout (OpenID Connect RP-Initiated Logout 1.0): its
// end_session_endpoint from discovery with id_token_hint, post_logout_redirect_uri (config, default the GUI's sign-in
// page), client_id and a random state. ok is false when the provider has no end_session_endpoint (or can't be
// reached): its session then stays active.
func (s *Service) EndSessionURL(name, idToken string) (string, bool) {
	p := s.Provider(name)
	if p == nil {
		return "", false
	}
	op, _, err := p.discover()
	if err != nil {
		return "", false
	}
	var meta struct {
		EndSession string `json:"end_session_endpoint"`
	}
	if op.Claims(&meta) != nil || meta.EndSession == "" {
		return "", false
	}
	u, err := url.Parse(meta.EndSession)
	if err != nil || (u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1"))) {
		return "", false
	}
	q := u.Query()
	if idToken != "" {
		q.Set("id_token_hint", idToken)
	}
	if p.Cfg.PostLogoutRedirectURL != "" {
		q.Set("post_logout_redirect_uri", p.Cfg.PostLogoutRedirectURL)
	}
	q.Set("client_id", p.Cfg.ClientID)
	q.Set("state", randHex(16))
	u.RawQuery = q.Encode()
	return u.String(), true
}

// Result is a finished sign-in.
type Result struct {
	Session, UserID, User, Level, Next string
	StepUp                             bool
}

// Refused is a refused sign-in. Reason (technical) goes to the audit log and the server log; Message() says it in
// plain words for the browser (N335). Next and StepUp let the failure page retry what the user was doing.
type Refused struct {
	Reason   string
	Provider string // display name, when known
	Next     string // the page the sign-in or step-up was for
	StepUp   bool
}

// Message is the reason in plain words.
func (e *Refused) Message() string {
	r, p := e.Reason, e.Provider
	if p == "" {
		p = "the provider"
	}
	switch {
	case strings.HasPrefix(r, "state"):
		return "This sign-in was already used, has expired (10 minutes), or was started in another browser or window."
	case strings.Contains(r, "auth_time"):
		return "The sign-in at " + p + " was older than 5 minutes, or " + p + " didn't say when it happened (auth_time): it doesn't count as a fresh confirmation."
	case strings.HasPrefix(r, "required claim acrs"):
		return p + " didn't confirm the authentication context (" + strings.TrimPrefix(r, "required claim acrs missing or not one of ") + "): the sign-in wasn't made with the phishing-resistant method the context requires, e.g. your passkey."
	case strings.HasPrefix(r, "required claim"):
		return p + " didn't send a claim MMP requires (" + strings.TrimPrefix(r, "required claim ") + ")."
	case strings.Contains(r, "expired"):
		return "The sign-in token from " + p + " had already expired when it reached MMP."
	case strings.Contains(r, "nonce"):
		return "The answer from " + p + " doesn't belong to this sign-in."
	case strings.HasPrefix(r, "step-up signed in as another user"):
		return "You confirmed at " + p + " as a different user than the one signed in to MMP."
	case strings.HasPrefix(r, "step-up through"):
		return p + " doesn't count as a phishing-resistant sign-in, so it can't confirm this action."
	case strings.HasPrefix(r, "user ") && (strings.HasSuffix(r, " is disabled")):
		return "This account is disabled in MMP."
	case strings.HasPrefix(r, "code exchange"), strings.HasPrefix(r, "no ID token"):
		return "MMP couldn't redeem the sign-in at " + p + "."
	}
	return "The sign-in was refused."
}

func (e *Refused) Error() string { return "oidc: sign-in refused: " + e.Reason }

// Claims are the checked claims of an ID token.
type Claims struct {
	Subject, Username, DirectoryID string
	Groups                         []string
	GroupsOverage                  bool
	AuthTime                       int64
	Raw                            map[string]any
}

// Verify checks a raw ID token from the provider's token endpoint: signature (JWKS), issuer, audience, expiry (with
// the service clock), the nonce of this flow and the required claims.
func (s *Service) Verify(ctx context.Context, p *Provider, raw, nonce string) (*Claims, error) {
	_, vf, err := p.discover()
	if err != nil {
		return nil, err
	}
	if s.Now != nil { // a test clock
		op, _, _ := p.discover()
		vf = op.VerifierContext(p.ctx(context.Background()), &gooidc.Config{ClientID: p.Cfg.ClientID, Now: s.Now, SkipExpiryCheck: true})
	}
	tok, err := vf.Verify(p.ctx(ctx), raw)
	if err != nil {
		return nil, &Refused{Reason: "ID token: " + err.Error()}
	}
	// Expiry with a small leeway for clock skew (N335); the token is used once, at once, and bound to the nonce.
	if tok.Expiry.IsZero() || s.now().After(tok.Expiry.Add(ExpiryLeeway)) {
		return nil, &Refused{Reason: fmt.Sprintf("ID token: expired at %s (now %s, leeway %s)", tok.Expiry.UTC().Format(time.RFC3339),
			s.now().UTC().Format(time.RFC3339), ExpiryLeeway)}
	}
	if nonce == "" || subtle.ConstantTimeCompare([]byte(tok.Nonce), []byte(nonce)) != 1 {
		return nil, &Refused{Reason: "ID token: nonce missing or not this sign-in's"}
	}
	var m map[string]any
	if err := tok.Claims(&m); err != nil {
		return nil, &Refused{Reason: "ID token claims: " + err.Error()}
	}
	c := &Claims{Subject: tok.Subject, Raw: m}
	if c.Subject == "" {
		return nil, &Refused{Reason: "ID token without sub"}
	}
	for k, allowed := range p.Cfg.RequiredClaims {
		if !claimHas(m[k], allowed) {
			return nil, &Refused{Reason: fmt.Sprintf("required claim %s missing or not one of %v", k, allowed)}
		}
	}
	c.Username, _ = m[p.Cfg.UsernameClaim].(string)
	if c.Username == "" {
		c.Username, _ = m["email"].(string)
	}
	if c.Username == "" {
		c.Username = c.Subject
	}
	c.DirectoryID = c.Subject
	if p.Cfg.Sync == "entra" || p.Cfg.Sync == "" {
		if oid, _ := m["oid"].(string); oid != "" { // Entra: sub is pairwise per app; Graph knows the object ID
			c.DirectoryID = oid
		}
	}
	if at, ok := m["auth_time"].(float64); ok {
		c.AuthTime = int64(at)
	}
	switch g := m[p.Cfg.GroupsClaim].(type) {
	case nil:
		if names, ok := m["_claim_names"].(map[string]any); ok && names[p.Cfg.GroupsClaim] != nil {
			c.GroupsOverage = true // Entra: too many groups for the token; they come from Graph
		}
	case []any:
		for _, v := range g {
			if s, ok := v.(string); ok && s != "" {
				c.Groups = append(c.Groups, s)
			}
		}
	case string:
		c.Groups = []string{g}
	default:
		return nil, &Refused{Reason: "groups claim " + p.Cfg.GroupsClaim + " is not a list of strings"}
	}
	sort.Strings(c.Groups)
	c.Groups = slices.Compact(c.Groups)
	return c, nil
}

// claimHas: the claim is a string equal to one of allowed, or a list containing one of them.
func claimHas(v any, allowed []string) bool {
	switch x := v.(type) {
	case string:
		return slices.Contains(allowed, x)
	case []any:
		for _, e := range x {
			if s, ok := e.(string); ok && slices.Contains(allowed, s) {
				return true
			}
		}
	}
	return false
}

// Finish completes a sign-in at the redirect back: the state must match the browser's cookie and an unused,
// unexpired flow of this provider; the code is exchanged with the PKCE verifier, the ID token checked (Verify), the
// user provisioned on first sign-in, its group bindings recomputed and a browser session issued. Every refusal is
// audited (auth.login_failed) and returned as *Refused.
func (s *Service) Finish(ctx context.Context, name, state, cookieState, code, source string) (*Result, error) {
	var f flow
	var stepUser sql.NullString
	fail := func(reason string) (*Result, error) {
		db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
			return audit.Append(ctx, tx, "anonymous@"+source, "auth.login_failed", "oidc:"+name, map[string]any{"provider": name, "reason": reason})
		})
		if s.Log != nil {
			s.Log.Printf("oidc: %s sign-in refused from %s: %s", name, source, reason)
		}
		rf := &Refused{Reason: reason, Next: f.Next, StepUp: stepUser.Valid}
		if p := s.Provider(name); p != nil {
			rf.Provider = p.Cfg.DisplayName
		}
		return nil, rf
	}
	p := s.Provider(name)
	if p == nil {
		return fail("unknown provider")
	}
	if state == "" || len(cookieState) != len(state) || subtle.ConstantTimeCompare([]byte(state), []byte(cookieState)) != 1 {
		return fail("state doesn't match this browser's sign-in")
	}
	now := s.now().Unix()
	res, err := s.DB.ExecContext(ctx, `UPDATE auth_challenges SET used_at = ? WHERE purpose = 'oidc' AND nonce = ? AND used_at IS NULL
		AND expires_at >= ?`, now, stateKey(state), now)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fail("state unknown, used or expired")
	}
	var data []byte
	if err := s.DB.QueryRowContext(ctx, "SELECT data, user_id FROM auth_challenges WHERE purpose = 'oidc' AND nonce = ?", stateKey(state)).
		Scan(&data, &stepUser); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &f); err != nil || f.Provider != name {
		return fail("the flow belongs to another provider")
	}
	if code == "" {
		return fail("no authorization code")
	}
	op, _, err := p.discover()
	if err != nil {
		return fail(err.Error())
	}
	xctx, cancel := context.WithTimeout(p.ctx(ctx), 20*time.Second)
	defer cancel()
	tok, err := p.oauth(op).Exchange(xctx, code, oauth2.VerifierOption(f.Verifier))
	if err != nil {
		return fail("code exchange: " + err.Error())
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return fail("no ID token in the token response")
	}
	c, err := s.Verify(ctx, p, raw, f.Nonce)
	var rf *Refused
	if errors.As(err, &rf) {
		return fail(rf.Reason)
	}
	if err != nil {
		return nil, err
	}
	if c.GroupsOverage {
		if p.Cfg.Sync != "entra" {
			return fail("the token has a groups overage and the provider has no Graph sync")
		}
		if c.Groups, err = s.groupsFromDirectory(ctx, p, c.DirectoryID); err != nil {
			return fail("groups overage, Graph lookup: " + err.Error())
		}
	}
	level := "totp"
	if p.Cfg.PhishingResistant {
		level = "webauthn"
	}
	authAt := now
	if c.AuthTime > 0 && c.AuthTime < now {
		authAt = c.AuthTime
	}
	if stepUser.Valid {
		if level != "webauthn" {
			return fail("step-up through a provider that isn't phishing-resistant")
		}
		if c.AuthTime == 0 || now-c.AuthTime > authn.StepUpWindow {
			return fail("step-up without a fresh sign-in at the provider (auth_time)")
		}
	}
	var out *Result
	err = db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
		uid, display, err := s.provision(ctx, tx, p, c)
		if err != nil {
			return err
		}
		if stepUser.Valid && stepUser.String != uid {
			return &Refused{Reason: "step-up signed in as another user"}
		}
		var st string
		if err := tx.QueryRowContext(ctx, "SELECT state FROM users WHERE user_id = ?", uid).Scan(&st); err != nil {
			return err
		}
		if st != "active" {
			return &Refused{Reason: "user " + display + " is " + st}
		}
		if _, err := s.recompute(ctx, tx, uid, p.Cfg, c.Groups, "oidc:"+name, "login"); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE oidc_identities SET last_login_at = NOW(6) WHERE provider = ? AND subject = ?", name, c.Subject); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE users SET last_seen_at = NOW(6) WHERE user_id = ?", uid); err != nil {
			return err
		}
		sess, err := s.Auth.NewSessionAt(ctx, tx, uid, "browser", level, authAt, name, raw)
		if err != nil {
			return err
		}
		out = &Result{Session: sess, UserID: uid, User: display, Level: level, Next: f.Next, StepUp: stepUser.Valid}
		if stepUser.Valid && f.Replace != "" {
			if _, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE session_id_hash = ? AND user_id = ?", f.Replace, uid); err != nil {
				return err
			}
			if err := authn.RebindPending(ctx, tx, uid, f.Replace, authn.SessionKey(sess)); err != nil {
				return err
			}
		}
		return audit.Append(ctx, tx, "user:"+uid, "auth.login", "oidc:"+name, map[string]any{"client": "browser", "provider": name,
			"subject": c.Subject, "auth_level": level, "groups": c.Groups, "step_up": stepUser.Valid})
	})
	if errors.As(err, &rf) {
		return fail(rf.Reason)
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}

// provision finds the user of (provider, subject) or creates it (kind oidc, no direct roles), and stores the
// identity's user name, directory ID and groups.
func (s *Service) provision(ctx context.Context, tx *sql.Tx, p *Provider, c *Claims) (string, string, error) {
	groups, _ := json.Marshal(nonNil(c.Groups))
	var uid string
	err := tx.QueryRowContext(ctx, "SELECT user_id FROM oidc_identities WHERE provider = ? AND subject = ? FOR UPDATE", p.Cfg.Name, c.Subject).Scan(&uid)
	if errors.Is(err, sql.ErrNoRows) {
		uid = ids.NewUUIDv7()
		display, err := s.freeName(ctx, tx, fmt.Sprintf("%s (%s)", trunc(c.Username, 200), p.Cfg.Name))
		if err != nil {
			return "", "", err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO users (user_id, display_name, kind, state, break_glass, last_seen_at) VALUES (?, ?, 'oidc', 'active', FALSE, NOW(6))",
			uid, display); err != nil {
			return "", "", err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO oidc_identities (provider, subject, user_id, username, directory_id, last_groups, last_login_at)
			VALUES (?, ?, ?, ?, ?, ?, NOW(6))`, p.Cfg.Name, c.Subject, uid, trunc(c.Username, 255), trunc(c.DirectoryID, 255), string(groups)); err != nil {
			return "", "", err
		}
		if err := audit.Append(ctx, tx, "oidc:"+p.Cfg.Name, "user.create", uid, map[string]any{"name": display, "kind": "oidc",
			"provider": p.Cfg.Name, "subject": c.Subject}); err != nil {
			return "", "", err
		}
		return uid, display, nil
	}
	if err != nil {
		return "", "", err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE oidc_identities SET username = ?, directory_id = ? WHERE provider = ? AND subject = ?",
		trunc(c.Username, 255), trunc(c.DirectoryID, 255), p.Cfg.Name, c.Subject); err != nil {
		return "", "", err
	}
	var display string
	err = tx.QueryRowContext(ctx, "SELECT display_name FROM users WHERE user_id = ?", uid).Scan(&display)
	return uid, display, err
}

func (s *Service) freeName(ctx context.Context, tx *sql.Tx, base string) (string, error) {
	name := base
	for i := 2; i < 100; i++ {
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM users WHERE display_name = ?", name).Scan(&n); err != nil {
			return "", err
		}
		if n == 0 {
			return name, nil
		}
		name = fmt.Sprintf("%s %d", base, i)
	}
	return "", errors.New("oidc: no free display name for " + base)
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func nonNil(a []string) []string {
	if a == nil {
		return []string{}
	}
	return a
}

// Change is one binding change of a recompute.
type Change struct {
	UserID, Role, Op string // Op: add or remove
}

// recompute sets the user's oidc_group bindings to the roles its groups map to (8.1, HLD 4.1). Roles with step-up
// actions are skipped for a totp-level provider. A direct binding of a mapped role stays direct. When the user lost
// a mapped group and holds direct bindings, it gets review_flag. Stores the groups as last_groups.
func (s *Service) recompute(ctx context.Context, tx *sql.Tx, uid string, pc config.OIDCProvider, groups []string, actor, why string) ([]Change, error) {
	var prevJSON string
	if err := tx.QueryRowContext(ctx, "SELECT last_groups FROM oidc_identities WHERE user_id = ? FOR UPDATE", uid).Scan(&prevJSON); err != nil {
		return nil, err
	}
	var prev []string
	json.Unmarshal([]byte(prevJSON), &prev)
	maps, err := mappings(ctx, tx, pc.Name)
	if err != nil {
		return nil, err
	}
	mapped := map[string]bool{}
	want := map[string]bool{}
	for _, m := range maps {
		mapped[m.Group] = true
		if !slices.Contains(groups, m.Group) {
			continue
		}
		if !pc.PhishingResistant {
			step, err := rbac.RoleNeedsStepUp(ctx, tx, m.Role)
			if err != nil {
				return nil, err
			}
			if step {
				if s.Log != nil {
					s.Log.Printf("oidc: %s mapping %s -> %s skipped: the provider signs in at the totp level", pc.Name, m.Group, m.Role)
				}
				continue
			}
		}
		want[m.Role] = true
	}
	rows, err := tx.QueryContext(ctx, "SELECT role_id, source FROM role_bindings WHERE principal_kind = 'user' AND principal_id = ? FOR UPDATE", uid)
	if err != nil {
		return nil, err
	}
	have := map[string]string{}
	for rows.Next() {
		var r, src string
		if err := rows.Scan(&r, &src); err != nil {
			rows.Close()
			return nil, err
		}
		have[r] = src
	}
	rows.Close()
	var changes []Change
	for r, src := range have {
		if src == "oidc_group" && !want[r] {
			if _, err := tx.ExecContext(ctx, "DELETE FROM role_bindings WHERE principal_kind = 'user' AND principal_id = ? AND role_id = ? AND source = 'oidc_group'", uid, r); err != nil {
				return nil, err
			}
			changes = append(changes, Change{uid, r, "remove"})
		}
	}
	for r := range want {
		if _, ok := have[r]; !ok {
			if _, err := tx.ExecContext(ctx, "INSERT INTO role_bindings (principal_kind, principal_id, role_id, source) VALUES ('user', ?, ?, 'oidc_group')", uid, r); err != nil {
				return nil, err
			}
			changes = append(changes, Change{uid, r, "add"})
		}
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].Op+changes[i].Role < changes[j].Op+changes[j].Role })
	lost := false
	for _, g := range prev {
		if mapped[g] && !slices.Contains(groups, g) {
			lost = true
		}
	}
	if lost {
		direct := false
		for _, src := range have {
			direct = direct || src == "direct"
		}
		if direct {
			if _, err := tx.ExecContext(ctx, "UPDATE users SET review_flag = TRUE WHERE user_id = ?", uid); err != nil {
				return nil, err
			}
			if err := audit.Append(ctx, tx, actor, "user.review_flag", uid, map[string]any{"reason": "lost a mapped OIDC group; direct bindings kept"}); err != nil {
				return nil, err
			}
		}
	}
	gj, _ := json.Marshal(nonNil(groups))
	if _, err := tx.ExecContext(ctx, "UPDATE oidc_identities SET last_groups = ? WHERE user_id = ?", string(gj), uid); err != nil {
		return nil, err
	}
	for _, c := range changes {
		if err := audit.Append(ctx, tx, actor, "role_binding."+c.Op, uid, map[string]any{"role": c.Role, "source": "oidc_group", "provider": pc.Name, "why": why}); err != nil {
			return nil, err
		}
	}
	return changes, nil
}

// Mapping is an oidc_group_mappings row.
type Mapping struct {
	Provider, Group, Role, CreatedBy string
	CreatedAt                        int64 // Unix seconds
}

func mappings(ctx context.Context, q db.Querier, provider string) ([]Mapping, error) {
	rows, err := q.QueryContext(ctx, `SELECT provider, group_id, role_id, created_by, CAST(FLOOR(UNIX_TIMESTAMP(created_at)) AS SIGNED) FROM oidc_group_mappings
		WHERE (? = '' OR provider = ?) ORDER BY provider, group_id, role_id`, provider, provider)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Mapping
	for rows.Next() {
		var m Mapping
		if err := rows.Scan(&m.Provider, &m.Group, &m.Role, &m.CreatedBy, &m.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// Mappings lists the group mappings (all providers when provider is empty).
func Mappings(ctx context.Context, q db.Querier, provider string) ([]Mapping, error) {
	return mappings(ctx, q, provider)
}

// Admin manages group mappings from the config's provider list (mmp-admin; no secrets needed).
type Admin struct {
	DB        *sql.DB
	Providers []config.OIDCProvider
	Log       *log.Logger
}

func (a *Admin) provider(name string) (config.OIDCProvider, error) {
	for _, p := range a.Providers {
		if p.Name == name {
			return p, nil
		}
	}
	return config.OIDCProvider{}, fmt.Errorf("oidc: no provider %q in the config", name)
}

// AddMapping maps a group to a role. A role with step-up actions needs a phishing-resistant provider (8.1). The
// users who have the group get the binding at once (from their last_groups).
func (a *Admin) AddMapping(ctx context.Context, provider, group, role, actor string) ([]Change, error) {
	pc, err := a.provider(provider)
	if err != nil {
		return nil, err
	}
	if group == "" || len(group) > 255 {
		return nil, errors.New("oidc: group: 1-255 characters")
	}
	var changes []Change
	err = db.Tx(ctx, a.DB, func(tx *sql.Tx) error {
		ok, err := rbac.RoleExists(ctx, tx, role)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("oidc: no role %s", role)
		}
		if !pc.PhishingResistant {
			step, err := rbac.RoleNeedsStepUp(ctx, tx, role)
			if err != nil {
				return err
			}
			if step {
				return fmt.Errorf("oidc: provider %s signs in at the totp level (no phishing_resistant required claims): %w", provider, rbac.ErrNeedsWebAuthn)
			}
		}
		res, err := tx.ExecContext(ctx, "INSERT IGNORE INTO oidc_group_mappings (provider, group_id, role_id, created_by, created_at) VALUES (?, ?, ?, ?, NOW(6))",
			provider, group, role, actor)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return fmt.Errorf("oidc: %s group %s is already mapped to %s", provider, group, role)
		}
		if err := audit.Append(ctx, tx, actor, "oidc_mapping.add", provider+"/"+group, map[string]any{"provider": provider, "group": group, "role": role}); err != nil {
			return err
		}
		changes, err = (&Service{Log: a.Log}).recomputeAll(ctx, tx, pc, actor, "mapping added")
		return err
	})
	return changes, err
}

// RemoveMapping removes a mapping; the bindings it gave go at once.
func (a *Admin) RemoveMapping(ctx context.Context, provider, group, role, actor string) ([]Change, error) {
	pc, err := a.provider(provider)
	if err != nil {
		return nil, err
	}
	var changes []Change
	err = db.Tx(ctx, a.DB, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "DELETE FROM oidc_group_mappings WHERE provider = ? AND group_id = ? AND role_id = ?", provider, group, role)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return fmt.Errorf("oidc: no mapping %s group %s -> %s", provider, group, role)
		}
		if err := audit.Append(ctx, tx, actor, "oidc_mapping.remove", provider+"/"+group, map[string]any{"provider": provider, "group": group, "role": role}); err != nil {
			return err
		}
		changes, err = (&Service{Log: a.Log}).recomputeAll(ctx, tx, pc, actor, "mapping removed")
		return err
	})
	return changes, err
}

// Purge removes a provider that left the config (N330): its group mappings, and its users with their bindings,
// sessions, open registration codes and credentials. Audit rows stay. Refused while the provider is configured.
func (a *Admin) Purge(ctx context.Context, provider, actor string) (users, maps int, err error) {
	if _, err := a.provider(provider); err == nil {
		return 0, 0, fmt.Errorf("oidc: provider %s is still in the config: remove it there first", provider)
	}
	err = db.Tx(ctx, a.DB, func(tx *sql.Tx) error {
		ms, err := mappings(ctx, tx, provider)
		if err != nil {
			return err
		}
		for _, m := range ms {
			if _, err := tx.ExecContext(ctx, "DELETE FROM oidc_group_mappings WHERE provider = ? AND group_id = ? AND role_id = ?", provider, m.Group, m.Role); err != nil {
				return err
			}
			if err := audit.Append(ctx, tx, actor, "oidc_mapping.remove", provider+"/"+m.Group, map[string]any{"provider": provider, "group": m.Group,
				"role": m.Role, "why": "provider removed"}); err != nil {
				return err
			}
		}
		maps = len(ms)
		rows, err := tx.QueryContext(ctx, `SELECT i.user_id, u.display_name, i.subject FROM oidc_identities i JOIN users u ON u.user_id = i.user_id
			WHERE i.provider = ? AND u.kind = 'oidc'`, provider)
		if err != nil {
			return err
		}
		type usr struct{ id, name, sub string }
		var us []usr
		for rows.Next() {
			var x usr
			if err := rows.Scan(&x.id, &x.name, &x.sub); err != nil {
				rows.Close()
				return err
			}
			us = append(us, x)
		}
		rows.Close()
		for _, x := range us {
			for _, q := range []string{
				"DELETE FROM role_bindings WHERE principal_kind = 'user' AND principal_id = ?",
				"DELETE FROM sessions WHERE user_id = ?",
				"DELETE FROM registration_codes WHERE user_id = ?",
				"DELETE FROM webauthn_credentials WHERE user_id = ?",
				"DELETE FROM auth_challenges WHERE user_id = ?",
				"DELETE FROM oidc_identities WHERE user_id = ?",
				"DELETE FROM users WHERE user_id = ? AND kind = 'oidc'",
			} {
				if _, err := tx.ExecContext(ctx, q, x.id); err != nil {
					return err
				}
			}
			if err := audit.Append(ctx, tx, actor, "user.delete", x.id, map[string]any{"name": x.name, "kind": "oidc", "provider": provider,
				"subject": x.sub, "why": "provider removed"}); err != nil {
				return err
			}
		}
		users = len(us)
		return nil
	})
	return users, maps, err
}

// recomputeAll recomputes every identity of the provider from its stored groups.
func (s *Service) recomputeAll(ctx context.Context, tx *sql.Tx, pc config.OIDCProvider, actor, why string) ([]Change, error) {
	rows, err := tx.QueryContext(ctx, "SELECT user_id, last_groups FROM oidc_identities WHERE provider = ?", pc.Name)
	if err != nil {
		return nil, err
	}
	type idg struct {
		uid    string
		groups []string
	}
	var all []idg
	for rows.Next() {
		var x idg
		var gj string
		if err := rows.Scan(&x.uid, &gj); err != nil {
			rows.Close()
			return nil, err
		}
		json.Unmarshal([]byte(gj), &x.groups)
		all = append(all, x)
	}
	rows.Close()
	var changes []Change
	for _, x := range all {
		c, err := s.recompute(ctx, tx, x.uid, pc, x.groups, actor, why)
		if err != nil {
			return nil, err
		}
		changes = append(changes, c...)
	}
	return changes, nil
}

// Identity is an oidc_identities row with its user.
type Identity struct {
	Provider, Subject, UserID, User, Username, State string
	Groups                                           []string
	LastLogin, LastSync                              int64 // Unix seconds, 0 = never
	ReviewFlag                                       bool
}

// Identities lists the OIDC identities.
func Identities(ctx context.Context, q db.Querier) ([]Identity, error) {
	rows, err := q.QueryContext(ctx, `SELECT i.provider, i.subject, i.user_id, u.display_name, i.username, u.state, i.last_groups,
		COALESCE(CAST(FLOOR(UNIX_TIMESTAMP(i.last_login_at)) AS SIGNED), 0), COALESCE(CAST(FLOOR(UNIX_TIMESTAMP(i.last_sync_at)) AS SIGNED), 0), u.review_flag FROM oidc_identities i JOIN users u ON u.user_id = i.user_id ORDER BY i.provider, i.username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Identity
	for rows.Next() {
		var x Identity
		var gj string
		if err := rows.Scan(&x.Provider, &x.Subject, &x.UserID, &x.User, &x.Username, &x.State, &gj, &x.LastLogin, &x.LastSync, &x.ReviewFlag); err != nil {
			return nil, err
		}
		json.Unmarshal([]byte(gj), &x.Groups)
		out = append(out, x)
	}
	return out, rows.Err()
}
