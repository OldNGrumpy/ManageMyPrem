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
