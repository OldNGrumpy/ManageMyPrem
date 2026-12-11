// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func load(t *testing.T, oidc string) (*Config, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "server.json")
	os.WriteFile(p, []byte(`{"installation_id":"0193f6a2-5b1c-7d4e-9f00-3a1b2c3d4e5f","public_names":["mmp.example.test"],"listen":{"agent":":8445"},
		"db":{"dsn":"mmp@tcp(127.0.0.1:3306)/mmp"},"keys":{"job":"j"},"tls":{"cert":"c","key":"k","device_ca":"d","pki_dir":"p"},
		"trust_root_key_ids":["ed25519:00"],"auth":{"oidc":[`+oidc+`]}}`), 0o600)
	return Load(p)
}

// [[auth.oidc]] (slice 11b): defaults, and the checks.
func TestOIDC(t *testing.T) {
	c, err := load(t, `{"name":"entra","issuer":"https://login.microsoftonline.com/t/v2.0","client_id":"c","client_secret_credential":"oidc-entra"}`)
	if err != nil {
		t.Fatal(err)
	}
	p := c.Auth.OIDC[0]
	if p.DisplayName != "entra" || p.GroupsClaim != "groups" || p.UsernameClaim != "preferred_username" ||
		p.RedirectURL != "https://mmp.example.test:9443/auth/oidc/entra/callback" || p.PhishingResistant ||
		p.PostLogoutRedirectURL != "https://mmp.example.test:9443/login" || p.Prompt != "" {
		t.Fatalf("defaults %+v", p)
	}
	c, err = load(t, `{"name":"entra","issuer":"https://x","client_id":"c","client_secret_credential":"s","phishing_resistant":true,
		"required_claims":{"acrs":["c1"]},"claims_request":{"id_token":{"acrs":{"essential":true,"values":["c1"]}}}}`)
	if err != nil || string(c.Auth.OIDC[0].ClaimsRequest) != `{"id_token":{"acrs":{"essential":true,"values":["c1"]}}}` {
		t.Fatalf("claims_request: %v %s", err, c.Auth.OIDC[0].ClaimsRequest)
	}
	for _, bad := range []struct{ conf, want string }{
		{`{"name":"Entra","issuer":"https://x","client_id":"c","client_secret_credential":"s"}`, "name"},
		{`{"name":"e","issuer":"https://x","client_id":"c","client_secret_credential":"s"},{"name":"e","issuer":"https://y","client_id":"c","client_secret_credential":"s"}`, "unique"},
		{`{"name":"e","issuer":"https://x","client_id":"c"}`, "client_secret_credential"},
		{`{"name":"e","issuer":"https://x","client_id":"c","client_secret_credential":"s","phishing_resistant":true}`, "phishing_resistant needs"},
		{`{"name":"e","issuer":"https://x","client_id":"c","client_secret_credential":"s","sync":"ldap"}`, "sync"},
		{`{"name":"e","issuer":"https://x","client_id":"c","client_secret_credential":"s","client_secret":"plain"}`, "unknown"},
		{`{"name":"e","issuer":"https://x","client_id":"c","client_secret_credential":"s","claims_request":"acrs"}`, "claims_request"},
		{`{"name":"e","issuer":"https://x","client_id":"c","client_secret_credential":"s","prompt":"none"}`, "prompt"},
		{`{"name":"e","issuer":"https://x","client_id":"c","client_secret_credential":"s","claims_request":{"access_token":{}}}`, "claims_request member"},
	} {
		if _, err := load(t, bad.conf); err == nil || !strings.Contains(err.Error(), bad.want) {
			t.Errorf("%s: %v, want %q", bad.conf, err, bad.want)
		}
	}
}

func loadNotify(t *testing.T, notify string) (*Config, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "server.json")
	os.WriteFile(p, []byte(`{"installation_id":"0193f6a2-5b1c-7d4e-9f00-3a1b2c3d4e5f","public_names":["mmp.example.test"],"listen":{"agent":":8445"},
		"db":{"dsn":"mmp@tcp(127.0.0.1:3306)/mmp"},"tls":{"cert":"c","key":"k","device_ca":"d","pki_dir":"p"},
		"trust_root_key_ids":["ed25519:00"],"notify":`+notify+`}`), 0o600)
	return Load(p)
}

// notify.smtp (docs/notifications.md): defaults, the four auth modes, and the checks.
func TestNotify(t *testing.T) {
	c, err := loadNotify(t, `{"smtp":{"host":"mail.example.com","from":"mmp@example.com"}}`)
	if err != nil {
		t.Fatal(err)
	}
	s := c.Notify.SMTP
	if s.Port != 587 || s.TLS != "starttls" || s.Auth != "none" || s.HELO != "mmp.example.test" || s.TimeoutS != 30 ||
		c.Notify.GUIURL != "https://mmp.example.test:9443" {
		t.Fatalf("defaults %+v %q", s, c.Notify.GUIURL)
	}
	c, err = loadNotify(t, `{}`)
	if err != nil || c.Notify.SMTP != nil {
		t.Fatalf("no smtp: %v", err)
	}
	for _, good := range []string{
		`{"smtp":{"host":"mail.example.com","tls":"implicit","from":"mmp@example.com","auth":"password","username":"mmp","password_credential":"mmp-smtp-password"}}`,
		`{"gui_url":"https://mmp.example.com/","smtp":{"host":"smtp.office365.com","from":"mmp@example.com","auth":"oauth2","oauth2":{"token_url":"https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000/oauth2/v2.0/token","client_id":"c","client_secret_credential":"mmp-smtp-oauth2","scope":"https://outlook.office365.com/.default"}}}`,
		`{"smtp":{"host":"192.0.2.25","from":"mmp@example.com","auth":"certificate","client_cert_file":"/etc/mmp/smtp.crt","client_key_credential":"mmp-smtp-client-key","ca_file":"/etc/mmp/mail-ca.pem"}}`,
		`{"smtp":{"host":"mail.example.com","port":25,"tls":"none","plaintext":true,"from":"mmp@example.com"}}`,
	} {
		c, err := loadNotify(t, good)
		if err != nil {
			t.Errorf("%s: %v", good, err)
			continue
		}
		if s := c.Notify.SMTP; s.Auth == "oauth2" && (s.Username != "mmp@example.com" || s.OAuth2.ClientAuth != "post" || c.Notify.GUIURL != "https://mmp.example.com") {
			t.Errorf("oauth2 defaults %+v %+v %s", s, s.OAuth2, c.Notify.GUIURL)
		}
		if s := c.Notify.SMTP; s.TLS == "implicit" && s.Port != 465 {
			t.Errorf("implicit port %d", s.Port)
		}
	}
	for _, bad := range []struct{ conf, want string }{
		{`{"smtp":{"from":"mmp@example.com"}}`, "host"},
		{`{"smtp":{"host":"mail.example.com\r\nX","from":"mmp@example.com"}}`, "host"},
		{`{"smtp":{"host":"mail.example.com","from":"MMP <mmp@example.com>"}}`, "from"},
		{`{"smtp":{"host":"mail.example.com","from":"mmp@example.com\r\nBcc: x@example.com"}}`, "from"},
		{`{"smtp":{"host":"mail.example.com","from":"mmp@example.com","tls":"none"}}`, "plaintext"},
		{`{"smtp":{"host":"mail.example.com","from":"mmp@example.com","plaintext":true}}`, "plaintext"},
		{`{"smtp":{"host":"mail.example.com","from":"mmp@example.com","tls":"ssl"}}`, "tls is"},
		{`{"smtp":{"host":"mail.example.com","from":"mmp@example.com","tls":"none","plaintext":true,"auth":"password","username":"u","password_credential":"p"}}`, "needs TLS"},
		{`{"smtp":{"host":"mail.example.com","from":"mmp@example.com","auth":"password","username":"u"}}`, "password_credential"},
		{`{"smtp":{"host":"mail.example.com","from":"mmp@example.com","auth":"password","password_credential":"p"}}`, "username"},
		{`{"smtp":{"host":"mail.example.com","from":"mmp@example.com","auth":"password","username":"u","password_credential":"/etc/secret"}}`, "credential name"},
		{`{"smtp":{"host":"mail.example.com","from":"mmp@example.com","auth":"password","username":"u","password":"hunter2"}}`, "unknown"},
		{`{"smtp":{"host":"mail.example.com","from":"mmp@example.com","password_credential":"p"}}`, "go with auth password"},
		{`{"smtp":{"host":"mail.example.com","from":"mmp@example.com","auth":"oauth2"}}`, "needs oauth2"},
		{`{"smtp":{"host":"mail.example.com","from":"mmp@example.com","auth":"oauth2","oauth2":{"token_url":"http://idp.example.com/token","client_id":"c","client_secret_credential":"s"}}}`, "https"},
		{`{"smtp":{"host":"mail.example.com","from":"mmp@example.com","auth":"oauth2","oauth2":{"token_url":"https://idp.example.com/token","client_id":"c"}}}`, "client_secret_credential"},
		{`{"smtp":{"host":"mail.example.com","from":"mmp@example.com","auth":"oauth2","oauth2":{"token_url":"https://idp.example.com/token","client_id":"c","client_secret_credential":"s","client_auth":"jwt"}}}`, "client_auth"},
		{`{"smtp":{"host":"mail.example.com","from":"mmp@example.com","auth":"certificate","client_key_credential":"k"}}`, "client_cert_file"},
		{`{"smtp":{"host":"mail.example.com","from":"mmp@example.com","auth":"certificate","client_cert_file":"c"}}`, "client_key_credential"},
		{`{"smtp":{"host":"mail.example.com","from":"mmp@example.com","auth":"kerberos"}}`, "auth is"},
		{`{"smtp":{"host":"mail.example.com","from":"mmp@example.com","timeout_s":1}}`, "timeout_s"},
		{`{"smtp":{"host":"mail.example.com","from":"mmp@example.com","port":70000}}`, "port"},
		{`{"gui_url":"javascript:alert(1)","smtp":{"host":"mail.example.com","from":"mmp@example.com"}}`, "gui_url"},
	} {
		if _, err := loadNotify(t, bad.conf); err == nil || !strings.Contains(err.Error(), bad.want) {
			t.Errorf("%s: %v, want %q", bad.conf, err, bad.want)
		}
	}
}

// time_zone: default UTC, an IANA name is kept, and a bad one names the key.
func TestTimeZone(t *testing.T) {
	load := func(extra string) (*Config, error) {
		p := filepath.Join(t.TempDir(), "server.json")
		os.WriteFile(p, []byte(`{"installation_id":"0193f6a2-5b1c-7d4e-9f00-3a1b2c3d4e5f","public_names":["mmp.example.test"],`+extra+`
			"db":{"dsn":"mmp@tcp(127.0.0.1:3306)/mmp"},"tls":{"cert":"c","key":"k","device_ca":"d","pki_dir":"p"},"trust_root_key_ids":["ed25519:00"]}`), 0o600)
		return Load(p)
	}
	if c, err := load(``); err != nil || c.TimeZone != "UTC" {
		t.Fatalf("default: %v %v", c, err)
	}
	if c, err := load(`"time_zone":"Europe/Stockholm",`); err != nil || c.TimeZone != "Europe/Stockholm" {
		t.Fatalf("Stockholm: %v", err)
	}
	for _, bad := range []string{"Mars/Olympus", "Local", "Europe/Stockholm ", "../etc"} {
		if _, err := load(`"time_zone":"` + bad + `",`); err == nil || !strings.Contains(err.Error(), "time_zone") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}
