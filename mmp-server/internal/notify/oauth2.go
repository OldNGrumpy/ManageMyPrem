// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package notify

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"mmp/server/internal/config"
	"mmp/server/internal/secrets"
)

// TokenSource gets app-only access tokens with the OAuth 2.0 client-credentials grant (RFC 6749 4.4) and caches
// each until one minute before it expires (Microsoft 365: token_url
// https://login.microsoftonline.com/<tenant>/oauth2/v2.0/token, scope https://outlook.office365.com/.default).
type TokenSource struct {
	Cfg  *config.SMTPOAuth2
	Read func(name string) ([]byte, error)
	// HTTP is the client for the token endpoint; nil: TLS 1.2 or later, system roots plus oauth2.ca_file.
	HTTP *http.Client
	Now  func() time.Time

	mu      sync.Mutex
	secret  string
	token   string
	expires time.Time
	fetches int
}

// Fetches is how many times the token endpoint was asked (tests).
func (s *TokenSource) Fetches() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fetches
}

// Invalidate drops the cached token.
func (s *TokenSource) Invalidate() {
	s.mu.Lock()
	s.token = ""
	s.mu.Unlock()
}

func (s *TokenSource) secretValues() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var v []string
	if s.secret != "" {
		v = append(v, s.secret)
	}
	if s.token != "" {
		v = append(v, s.token)
	}
	return v
}

func (s *TokenSource) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *TokenSource) client() (*http.Client, error) {
	if s.HTTP != nil {
		return s.HTTP, nil
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if s.Cfg.CAFile != "" {
		b, err := os.ReadFile(s.Cfg.CAFile)
		if err != nil || !roots.AppendCertsFromPEM(b) {
			return nil, &Error{Code: CodeToken, Text: "oauth2.ca_file can't be read or holds no PEM certificate"}
		}
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	s.HTTP = &http.Client{Transport: tr, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return s.HTTP, nil
}

// Token returns an access token and whether it came from the cache; force skips the cache.
func (s *TokenSource) Token(ctx context.Context, force bool) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !force && s.token != "" && s.now().Before(s.expires) {
		return s.token, true, nil
	}
	if s.secret == "" {
		b, err := s.Read(s.Cfg.ClientSecretCredential)
		if err != nil {
			return "", false, &Error{Code: CodeCredential, Text: "client secret credential " + s.Cfg.ClientSecretCredential + " not readable"}
		}
		s.secret = strings.TrimSpace(string(b))
		secrets.Clear(b)
		if s.secret == "" {
			return "", false, &Error{Code: CodeCredential, Text: "client secret credential " + s.Cfg.ClientSecretCredential + " is empty"}
		}
	}
	hc, err := s.client()
	if err != nil {
		return "", false, err
	}
	form := url.Values{"grant_type": {"client_credentials"}}
	if s.Cfg.Scope != "" {
		form.Set("scope", s.Cfg.Scope)
	}
	if s.Cfg.ClientAuth != "basic" {
		form.Set("client_id", s.Cfg.ClientID)
		form.Set("client_secret", s.secret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.Cfg.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", false, &Error{Code: CodeToken, Text: "token request can't be built"}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if s.Cfg.ClientAuth == "basic" { // RFC 6749 2.3.1: both form-encoded
		req.SetBasicAuth(url.QueryEscape(s.Cfg.ClientID), url.QueryEscape(s.secret))
	}
	s.fetches++
	resp, err := hc.Do(req)
	if err != nil {
		// url.Error carries the URL only (no form body): safe after scrub.
		return "", false, &Error{Code: CodeToken, Text: "token endpoint: " + err.Error()}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var r struct {
		AccessToken string          `json:"access_token"`
		TokenType   string          `json:"token_type"`
		ExpiresIn   json.RawMessage `json:"expires_in"`
		Error       string          `json:"error"`
		Description string          `json:"error_description"`
	}
	jerr := json.Unmarshal(body, &r)
	if resp.StatusCode != http.StatusOK {
		msg := fmt.Sprintf("token endpoint returned HTTP %d", resp.StatusCode)
		if r.Error != "" {
			msg += ": " + oneLine(r.Error, 60)
			if r.Description != "" {
				d, _, _ := strings.Cut(r.Description, "\n") // Entra: "AADSTS7000215: Invalid client secret provided. ..."
				msg += " (" + oneLine(d, 120) + ")"
			}
		}
		return "", false, &Error{Code: CodeToken, Text: msg}
	}
	if jerr != nil || r.AccessToken == "" {
		return "", false, &Error{Code: CodeToken, Text: "token endpoint returned no access_token"}
	}
	if r.TokenType != "" && !strings.EqualFold(r.TokenType, "bearer") {
		return "", false, &Error{Code: CodeToken, Text: "token endpoint returned token_type " + oneLine(r.TokenType, 20) + ", want Bearer"}
	}
	exp := int64(3600)
	if v := strings.Trim(string(r.ExpiresIn), `"`); v != "" { // a number, or a string (Entra v1)
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			exp = n
		}
	}
	margin := int64(60)
	if exp < 2*margin {
		margin = exp / 2
	}
	s.token, s.expires = r.AccessToken, s.now().Add(time.Duration(exp-margin)*time.Second)
	return s.token, false, nil
}
