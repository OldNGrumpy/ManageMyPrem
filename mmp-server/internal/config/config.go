// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package config reads the server configuration (LLD Server 3.4). Slice 1 reads JSON with the same strictness
// (unknown members are an error) instead of TOML, to avoid a dependency for now; the TOML file comes with packaging
// (slice 7). Nothing here affects security on clients: that lives in signed objects.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"os"
	"strings"
	"time"
	_ "time/tzdata" // zone names work on a server without zoneinfo

	"mmp/common/canon"
	"mmp/common/ids"
)

type Config struct {
	InstallationID string   `json:"installation_id"`
	PublicNames    []string `json:"public_names"`
	NodeID         string   `json:"node_id,omitempty"` // default: the host name
	// TimeZone is the zone the server's people think in (an IANA name, e.g. "Europe/Stockholm"; default "UTC"). It is
	// the default for the choices users make about time: the patch summary's zone and the zone of a new schedule.
	// Stored timestamps, logs and audit rows stay UTC.
	TimeZone string `json:"time_zone,omitempty"`
	Listen   struct {
		Agent string `json:"agent"`           // default ":8445"
		Admin string `json:"admin,omitempty"` // admin API (/admin/v1, LLD Server 8, 12.1), e.g. ":9443"; empty = off
		// Enroll is the enrollment listener (3.2, 5.1): default ":8444"; "off" turns it off on this node.
		Enroll string `json:"enroll,omitempty"`
		// Artifacts is the artifact listener (slice 7): GET /v1/artifacts/{sha256}, server-auth TLS, no client
		// certificate (downloads through mmp-egress carry none). Default ":8446"; "off" turns it off.
		Artifacts string `json:"artifacts,omitempty"`
	} `json:"listen"`
	// Artifacts is the artifact store (slice 7).
	Artifacts struct {
		Dir string `json:"dir,omitempty"` // default /var/lib/mmp/artifacts
	} `json:"artifacts"`
	// Enroll configures enrollment (5.1).
	Enroll struct {
		RatePerMin int `json:"rate_per_min,omitempty"` // requests per minute per source IP; default 10
	} `json:"enroll"`
	// About is the GUI's About page (LLD Server 12.2, 3.4, HLD R168, R169): source_url replaces the link to the
	// release's source, so a fork points it at its own.
	About struct {
		SourceURL string `json:"source_url,omitempty"`
	} `json:"about"`
	// Admin configures the admin API and its WebAuthn relying party (LLD Server 8.1, 8.4).
	Admin struct {
		Cert string `json:"cert,omitempty"` // default tls.cert
		Key  string `json:"key,omitempty"`  // default tls.key
		// RPID is the WebAuthn RP ID; it must equal POLICY.approval_rules.rp_id. Default: the first public name.
		RPID string `json:"rp_id,omitempty"`
		// ServerName is the name sign-in challenges are bound to (webauthn.LoginChallenge, R215); mmp-approve is
		// configured with the same name. Default: the first public name.
		ServerName string `json:"server_name,omitempty"`
		// Origins are the browser origins for registration and sign-in; mmp-approve: is always accepted (D15).
		// Default: https://<rp_id>:9443 and https://<rp_id>.
		Origins []string `json:"origins,omitempty"`
		// AttestationRoots is a PEM file of authenticator attestation roots (e.g. from FIDO MDS3). When set, a
		// credential is device-bound only if its attestation chains to one of them (8.4; N163).
		AttestationRoots string `json:"attestation_roots,omitempty"`
	} `json:"admin"`
	// Auth is the [auth] section (3.4, 8.1): OIDC providers ([[auth.oidc]]), each an equal way to sign in to the GUI
	// next to local WebAuthn accounts (Design 4.1, Q24).
	Auth struct {
		OIDC []OIDCProvider `json:"oidc,omitempty"`
	} `json:"auth"`
	// DB is the database (3.5). N154 (slice 12): three accounts by grants (mmp-admin db grants): dsn is the run-time
	// account (serve, worker, mmp-admin); retention_dsn the retention role's (raw-log pruning; default: dsn);
	// migrate_dsn the one mmp-server migrate uses (DDL; default: dsn).
	DB struct {
		DSN                   string `json:"dsn"`                     // "user@tcp(127.0.0.1:3306)/mmp"
		PasswordFile          string `json:"password_file,omitempty"` // read and inserted into the DSN
		RetentionDSN          string `json:"retention_dsn,omitempty"`
		RetentionPasswordFile string `json:"retention_password_file,omitempty"`
		MigrateDSN            string `json:"migrate_dsn,omitempty"`
		MigratePasswordFile   string `json:"migrate_password_file,omitempty"`
	} `json:"db"`
	Keys struct {
		Job string `json:"job,omitempty"` // job key file (mmp-admin keys new-job-key), 0600
		// JobCredential is the systemd credential holding the job key (N218, mmp-admin keys seal), e.g.
		// "mmp-job-key": $CREDENTIALS_DIRECTORY/<name> in the units (LoadCredentialEncrypted=), decrypted with
		// systemd-creds from /etc/credstore.encrypted/<name> for mmp-admin. It wins over job.
		JobCredential string `json:"job_credential,omitempty"`
	} `json:"keys"`
	TLS struct {
		Cert     string `json:"cert"`      // agent listener certificate (server TLS CA)
		Key      string `json:"key"`       //
		DeviceCA string `json:"device_ca"` // device CA certificate(s), PEM
		PKIDir   string `json:"pki_dir"`   // device-ca.crt/.key (mmp-admin pki init): device certificates (5.1, 5.2, 8.3)
		// DeviceCAKeyCredential is the systemd credential holding device-ca.key (N218, mmp-admin keys seal); the
		// certificate stays pki_dir/device-ca.crt. It wins over pki_dir/device-ca.key.
		DeviceCAKeyCredential string `json:"device_ca_key_credential,omitempty"`
	} `json:"tls"`
	// Rollout is the [rollout] section (3.4): the health gate's freshness (9.2, HLD R174).
	Rollout struct {
		HealthMaxAgeMin int64 `json:"health_max_age_min,omitempty"` // default 15
		TickS           int64 `json:"tick_s,omitempty"`             // worker evaluation interval; default 30 (the sweep runs every 2 ticks)
	} `json:"rollout"`
	// Retention is the [retention] section (3.6): raw logs (log_entries) default 90 days.
	Retention struct {
		LogDays int64 `json:"log_days,omitempty"`
	} `json:"retention"`
	// Notify is the [notify] section (docs/notifications.md): alerts sent by e-mail. Without notify.smtp nothing is
	// sent. Who gets which alerts is set in the GUI (notify_recipients), not here.
	Notify struct {
		// GUIURL is the GUI's public base URL for the links in the mails, e.g. "https://mmp.example.com:9443";
		// default: the first admin origin.
		GUIURL string `json:"gui_url,omitempty"`
		SMTP   *SMTP  `json:"smtp,omitempty"`
	} `json:"notify"`
	// TrustRootKeyIDs pins the trust root for the first POLICY import (Common 5.1 step 5, LLD Server 6.1), like the
	// installer's trust file on devices.
	TrustRootKeyIDs []string `json:"trust_root_key_ids"`
}

// OIDCProvider is one [[auth.oidc]] entry (LLD Server 3.4, 8.1).
type OIDCProvider struct {
	Name        string `json:"name"`                   // [a-z0-9-], 1-32: the URL path and oidc_identities.provider
	DisplayName string `json:"display_name,omitempty"` // the button text "Sign in with ..."; default: name
	Issuer      string `json:"issuer"`                 // https (http only for localhost tests)
	ClientID    string `json:"client_id"`
	// ClientSecretCredential is the systemd credential holding the client secret (3.4: secrets come from systemd
	// credentials): $CREDENTIALS_DIRECTORY/<name> (the units get it with ImportCredential=oidc-*). Outside a unit
	// (mmp-admin), /etc/credstore.encrypted/<name> is decrypted with systemd-creds, or /etc/credstore/<name> is read.
	ClientSecretCredential string `json:"client_secret_credential"`
	// GroupsClaim is the ID token claim with the user's groups; default "groups".
	GroupsClaim string `json:"groups_claim,omitempty"`
	// UsernameClaim names the user; default "preferred_username" (Entra: preferred_username is the UPN).
	UsernameClaim string `json:"username_claim,omitempty"`
	// RequiredClaims: each claim must be present and hold (or contain) one of the values, else sign-in is refused.
	RequiredClaims map[string][]string `json:"required_claims,omitempty"`
	// PhishingResistant states that RequiredClaims assert phishing-resistant MFA (e.g. an Entra authentication
	// context that requires a passkey): sessions then get auth_level webauthn, else totp (8.1). It needs RequiredClaims.
	PhishingResistant bool `json:"phishing_resistant,omitempty"`
	// ClaimsRequest is the OIDC "claims" authorization parameter (OIDC Core 5.5), sent with every sign-in and step-up,
	// e.g. Entra's authentication context: {"id_token":{"acrs":{"essential":true,"values":["c1"]}}}. The returned
	// claim is still checked against RequiredClaims (N328). An object with id_token and/or userinfo members.
	ClaimsRequest json.RawMessage `json:"claims_request,omitempty"`
	// Prompt is the OIDC prompt of every sign-in, e.g. "login" to re-authenticate at the provider each time even
	// while its own session lasts; default none (a step-up always asks with prompt=login). "none" isn't allowed.
	Prompt string `json:"prompt,omitempty"`
	// PostLogoutRedirectURL is where the provider sends the browser after its logout (RP-initiated logout); it must be
	// registered with the provider. Default <first admin origin>/login.
	PostLogoutRedirectURL string `json:"post_logout_redirect_url,omitempty"`
	// RedirectURL is the registered redirect URI; default <first admin origin>/auth/oidc/<name>/callback.
	RedirectURL string `json:"redirect_url,omitempty"`
	// Sync is the 6-hourly group sync (8.1): "entra" (Microsoft Graph), "keycloak" (admin REST API) or "" (none:
	// groups change at the next sign-in only). It uses the same client with the client-credentials grant.
	Sync string `json:"sync,omitempty"`
	// CAFile is an extra PEM CA bundle for the issuer's TLS (a lab provider with a private CA).
	CAFile string `json:"ca_file,omitempty"`
}

// SMTP is notify.smtp: the mail server the alerts go through (docs/notifications.md). Secrets are never in this
// file: password_credential, oauth2.client_secret_credential and client_key_credential name systemd credentials,
// read like the OIDC client secrets ($CREDENTIALS_DIRECTORY/<name> in the units, /etc/credstore.encrypted/<name>
// through systemd-creds or /etc/credstore/<name> outside them).
type SMTP struct {
	Host string `json:"host"`
	Port int    `json:"port,omitempty"` // default 587 (starttls), 465 (implicit), 25 (none)
	// TLS is "starttls" (default: the server must offer STARTTLS, else nothing is sent), "implicit" (TLS from the
	// first byte, port 465) or "none", which needs "plaintext": true as well and allows auth none only.
	TLS       string `json:"tls,omitempty"`
	Plaintext bool   `json:"plaintext,omitempty"`
	// TLSServerName is the name the server certificate must carry; default host.
	TLSServerName string `json:"tls_server_name,omitempty"`
	// CAFile is an extra PEM CA bundle next to the system roots (a mail server with a private CA).
	CAFile string `json:"ca_file,omitempty"`
	From   string `json:"from"`           // envelope and header sender, a bare address; the display name is "ManageMyPrem"
	HELO   string `json:"helo,omitempty"` // EHLO name; default the first public name, else the host name
	// Auth is "none" (default; the mail server relays for this host's address), "password" (AUTH PLAIN or LOGIN),
	// "oauth2" (client credentials → SASL XOAUTH2) or "certificate" (a TLS client certificate; SASL EXTERNAL when the
	// server offers it, otherwise the certificate alone).
	Auth               string      `json:"auth,omitempty"`
	Username           string      `json:"username,omitempty"` // password: required; oauth2: the mailbox, default from
	PasswordCredential string      `json:"password_credential,omitempty"`
	OAuth2             *SMTPOAuth2 `json:"oauth2,omitempty"`
	// ClientCertFile is the client certificate (PEM, may hold the chain); its key is the credential client_key_credential.
	ClientCertFile      string `json:"client_cert_file,omitempty"`
	ClientKeyCredential string `json:"client_key_credential,omitempty"`
	TimeoutS            int    `json:"timeout_s,omitempty"` // per mail, connect to QUIT; default 30
}

// SMTPOAuth2 is notify.smtp.oauth2: the client-credentials grant for SASL XOAUTH2 (Microsoft 365: token_url
// https://login.microsoftonline.com/<tenant>/oauth2/v2.0/token, scope https://outlook.office365.com/.default).
type SMTPOAuth2 struct {
	TokenURL               string `json:"token_url"`
	ClientID               string `json:"client_id"`
	ClientSecretCredential string `json:"client_secret_credential"`
	Scope                  string `json:"scope,omitempty"`
	// ClientAuth is how the client authenticates at the token endpoint: "post" (default, in the form) or "basic".
	ClientAuth string `json:"client_auth,omitempty"`
	CAFile     string `json:"ca_file,omitempty"` // extra PEM CA bundle for the token endpoint
}

// Load reads and checks a config file.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := canon.Decode(b, &c); err != nil {
		return nil, err
	}
	if !ids.ValidUUIDv7(c.InstallationID) {
		return nil, errors.New("config: installation_id must be a UUIDv7")
	}
	if c.TimeZone == "" {
		c.TimeZone = "UTC"
	}
	if c.TimeZone == "Local" || len(c.TimeZone) > 64 {
		return nil, fmt.Errorf("config: time_zone %q: not an IANA time zone name (for example Europe/Stockholm or UTC)", c.TimeZone)
	}
	if _, err := time.LoadLocation(c.TimeZone); err != nil {
		return nil, fmt.Errorf("config: time_zone %q: not an IANA time zone name (for example Europe/Stockholm or UTC)", c.TimeZone)
	}
	if c.Listen.Agent == "" {
		c.Listen.Agent = ":8445"
	}
	if c.Listen.Enroll == "" {
		c.Listen.Enroll = ":8444"
	}
	if c.Listen.Artifacts == "" {
		c.Listen.Artifacts = ":8446"
	}
	if c.Artifacts.Dir == "" {
		c.Artifacts.Dir = "/var/lib/mmp/artifacts"
	}
	if len(c.PublicNames) > 0 {
		if c.Admin.RPID == "" {
			c.Admin.RPID = c.PublicNames[0]
		}
		if c.Admin.ServerName == "" {
			c.Admin.ServerName = c.PublicNames[0]
		}
	}
	if len(c.Admin.Origins) == 0 && c.Admin.RPID != "" {
		c.Admin.Origins = []string{"https://" + c.Admin.RPID + ":9443", "https://" + c.Admin.RPID}
	}
	if c.Admin.Cert == "" {
		c.Admin.Cert, c.Admin.Key = c.TLS.Cert, c.TLS.Key
	}
	if c.Rollout.HealthMaxAgeMin == 0 {
		c.Rollout.HealthMaxAgeMin = 15
	}
	if c.Retention.LogDays == 0 {
		c.Retention.LogDays = 90
	}
	if c.Rollout.TickS <= 0 {
		c.Rollout.TickS = 30
	}
	if c.NodeID == "" {
		c.NodeID, _ = os.Hostname()
	}
	seen := map[string]bool{}
	for i := range c.Auth.OIDC {
		p := &c.Auth.OIDC[i]
		if !validName(p.Name) || seen[p.Name] {
			return nil, fmt.Errorf("config: auth.oidc[%d].name %q: 1-32 of a-z, 0-9, - and unique", i, p.Name)
		}
		seen[p.Name] = true
		if p.Issuer == "" || p.ClientID == "" || p.ClientSecretCredential == "" {
			return nil, fmt.Errorf("config: auth.oidc %s: issuer, client_id and client_secret_credential are required", p.Name)
		}
		if p.PhishingResistant && len(p.RequiredClaims) == 0 {
			return nil, fmt.Errorf("config: auth.oidc %s: phishing_resistant needs required_claims that assert it", p.Name)
		}
		if len(p.ClaimsRequest) > 0 {
			var cr map[string]map[string]any
			if err := json.Unmarshal(p.ClaimsRequest, &cr); err != nil || len(cr) == 0 {
				return nil, fmt.Errorf("config: auth.oidc %s: claims_request must be an object of id_token/userinfo claim requests", p.Name)
			}
			for k := range cr {
				if k != "id_token" && k != "userinfo" {
					return nil, fmt.Errorf("config: auth.oidc %s: claims_request member %q (id_token or userinfo)", p.Name, k)
				}
			}
		}
		if p.Sync != "" && p.Sync != "entra" && p.Sync != "keycloak" {
			return nil, fmt.Errorf("config: auth.oidc %s: sync is entra, keycloak or empty", p.Name)
		}
		if p.DisplayName == "" {
			p.DisplayName = p.Name
		}
		if p.GroupsClaim == "" {
			p.GroupsClaim = "groups"
		}
		if p.UsernameClaim == "" {
			p.UsernameClaim = "preferred_username"
		}
		for _, v := range strings.Fields(p.Prompt) {
			if v != "login" && v != "consent" && v != "select_account" {
				return nil, fmt.Errorf("config: auth.oidc %s: prompt %q (login, consent, select_account)", p.Name, v)
			}
		}
		if p.PostLogoutRedirectURL == "" && len(c.Admin.Origins) > 0 {
			p.PostLogoutRedirectURL = c.Admin.Origins[0] + "/login"
		}
		if p.RedirectURL == "" && len(c.Admin.Origins) > 0 {
			p.RedirectURL = c.Admin.Origins[0] + "/auth/oidc/" + p.Name + "/callback"
		}
	}
	if c.Notify.GUIURL == "" && len(c.Admin.Origins) > 0 {
		c.Notify.GUIURL = c.Admin.Origins[0]
	}
	c.Notify.GUIURL = strings.TrimRight(c.Notify.GUIURL, "/")
	if c.Notify.GUIURL != "" {
		if u, err := url.Parse(c.Notify.GUIURL); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || strings.ContainsAny(c.Notify.GUIURL, " \r\n") {
			return nil, errors.New("config: notify.gui_url must be an http(s) URL")
		}
	}
	if s := c.Notify.SMTP; s != nil {
		if s.HELO == "" && len(c.PublicNames) > 0 {
			s.HELO = c.PublicNames[0]
		}
		if s.HELO == "" {
			s.HELO = c.NodeID
		}
		if err := s.check(); err != nil {
			return nil, err
		}
	}
	if c.DB.DSN == "" || len(c.TrustRootKeyIDs) == 0 {
		return nil, errors.New("config: db.dsn and trust_root_key_ids are required")
	}
	return &c, nil
}

// DSN returns the run-time DSN with the password from password_file, if set.
func (c *Config) DSN() (string, error) { return withPassword(c.DB.DSN, c.DB.PasswordFile) }

// RetentionDSN is the retention account's DSN (N154); without retention_dsn, the run-time DSN.
func (c *Config) RetentionDSN() (string, error) {
	if c.DB.RetentionDSN == "" {
		return c.DSN()
	}
	return withPassword(c.DB.RetentionDSN, c.DB.RetentionPasswordFile)
}

// MigrateDSN is the migration account's DSN (N154); without migrate_dsn, the run-time DSN.
func (c *Config) MigrateDSN() (string, error) {
	if c.DB.MigrateDSN == "" {
		return c.DSN()
	}
	return withPassword(c.DB.MigrateDSN, c.DB.MigratePasswordFile)
}

func withPassword(dsn, file string) (string, error) {
	if file == "" {
		return dsn, nil
	}
	pw, err := os.ReadFile(file)
	if err != nil {
		return "", err
	}
	user, rest, ok := strings.Cut(dsn, "@")
	if !ok {
		return "", errors.New("config: a dsn must be user@tcp(host:port)/db when its password file is set")
	}
	return user + ":" + strings.TrimSpace(string(pw)) + "@" + rest, nil
}

// check validates notify.smtp and fills its defaults. Errors name the key, never a value that could be a secret.
func (s *SMTP) check() error {
	bad := func(f string, a ...any) error { return fmt.Errorf("config: notify.smtp: "+f, a...) }
	if !validHost(s.Host) {
		return bad("host must be a DNS name or an IP address")
	}
	if s.TLS == "" {
		s.TLS = "starttls"
	}
	switch s.TLS {
	case "starttls":
		if s.Port == 0 {
			s.Port = 587
		}
	case "implicit":
		if s.Port == 0 {
			s.Port = 465
		}
	case "none":
		if !s.Plaintext {
			return bad(`tls "none" sends mail unencrypted; it needs "plaintext": true as well`)
		}
		if s.Port == 0 {
			s.Port = 25
		}
	default:
		return bad(`tls is "starttls" (default), "implicit" or "none"`)
	}
	if s.Plaintext && s.TLS != "none" {
		return bad(`plaintext goes with tls "none" only`)
	}
	if s.Port < 1 || s.Port > 65535 {
		return bad("port must be 1..65535")
	}
	if s.TLSServerName != "" && !validHost(s.TLSServerName) {
		return bad("tls_server_name must be a DNS name or an IP address")
	}
	if !validMailbox(s.From) {
		return bad("from must be a bare e-mail address (user@domain)")
	}
	if !validHost(s.HELO) {
		return bad("helo must be a DNS name")
	}
	if s.Auth == "" {
		s.Auth = "none"
	}
	if s.TimeoutS == 0 {
		s.TimeoutS = 30
	}
	if s.TimeoutS < 5 || s.TimeoutS > 300 {
		return bad("timeout_s must be 5..300")
	}
	cred := func(key, name string) error {
		if name == "" {
			return bad("auth %s needs %s", s.Auth, key)
		}
		if strings.ContainsAny(name, "/\\") || name[0] == '.' || len(name) > 128 {
			return bad("%s must be a credential name, not a path or a secret", key)
		}
		return nil
	}
	if s.TLS == "none" && s.Auth != "none" {
		return bad(`auth %s needs TLS; tls "none" allows auth "none" only`, s.Auth)
	}
	if s.Auth != "password" && ((s.Username != "" && s.Auth != "oauth2") || s.PasswordCredential != "") {
		return bad("username and password_credential go with auth password (username also with oauth2)")
	}
	if s.Auth != "oauth2" && s.OAuth2 != nil {
		return bad("oauth2 goes with auth oauth2")
	}
	if s.Auth != "certificate" && (s.ClientCertFile != "" || s.ClientKeyCredential != "") {
		return bad("client_cert_file and client_key_credential go with auth certificate")
	}
	switch s.Auth {
	case "none":
	case "password":
		if s.Username == "" {
			return bad("auth password needs username")
		}
		if err := cred("password_credential", s.PasswordCredential); err != nil {
			return err
		}
	case "oauth2":
		o := s.OAuth2
		if o == nil {
			return bad("auth oauth2 needs oauth2 {token_url, client_id, client_secret_credential, scope}")
		}
		if u, err := url.Parse(o.TokenURL); err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			return bad("oauth2.token_url must be an https URL")
		}
		if o.ClientID == "" || strings.ContainsAny(o.ClientID, "\r\n") {
			return bad("oauth2.client_id is required")
		}
		if err := cred("oauth2.client_secret_credential", o.ClientSecretCredential); err != nil {
			return err
		}
		if strings.ContainsAny(o.Scope, "\r\n") {
			return bad("oauth2.scope: one line")
		}
		if o.ClientAuth == "" {
			o.ClientAuth = "post"
		}
		if o.ClientAuth != "post" && o.ClientAuth != "basic" {
			return bad(`oauth2.client_auth is "post" (default) or "basic"`)
		}
		if s.Username == "" {
			s.Username = s.From
		}
		if !validMailbox(s.Username) {
			return bad("username (the mailbox for XOAUTH2) must be an e-mail address")
		}
	case "certificate":
		if s.ClientCertFile == "" {
			return bad("auth certificate needs client_cert_file")
		}
		if err := cred("client_key_credential", s.ClientKeyCredential); err != nil {
			return err
		}
	default:
		return bad(`auth is "none", "password", "oauth2" or "certificate"`)
	}
	if strings.ContainsAny(s.Username, "\x00\r\n") {
		return bad("username: one line")
	}
	return nil
}

// validHost: a DNS name (letters, digits, '-', '.', '_') or an IP address.
func validHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	if net.ParseIP(h) != nil {
		return true
	}
	for _, r := range h {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '.' || r == '_') {
			return false
		}
	}
	return h[0] != '-' && h[0] != '.'
}

// validMailbox: a bare ASCII address local@domain as net/mail reads it, no display name.
func validMailbox(s string) bool {
	if s == "" || len(s) > 254 {
		return false
	}
	for _, r := range s {
		if r <= ' ' || r >= 0x7f {
			return false
		}
	}
	a, err := mail.ParseAddress(s)
	if err != nil || a.Name != "" || a.Address != s {
		return false
	}
	at := strings.LastIndexByte(s, '@')
	return at > 0 && at < len(s)-1
}

func validName(n string) bool {
	if len(n) == 0 || len(n) > 32 {
		return false
	}
	for _, r := range n {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}
