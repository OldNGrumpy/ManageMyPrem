// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package notify

// The SMTP transport (docs/notifications.md): one connection per mail, TLS 1.2 or later with the server certificate
// verified against the system roots (plus ca_file), STARTTLS required unless the config says plaintext, and one of
// four ways to authenticate. Secrets are read from systemd credentials when first needed and kept in memory; they
// are never logged and never part of an error text (scrub removes them as a last line of defence).

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"net/textproto"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"mmp/server/internal/config"
	"mmp/server/internal/secrets"
)

// Error is a send failure that is safe to show to a user and to store: a short code and a text without secrets.
// Permanent failures (the server refused the recipient or the message with a 5xx reply, or the address is invalid)
// are not retried.
type Error struct {
	Code      string
	Text      string
	Permanent bool
}

func (e *Error) Error() string { return e.Code + ": " + e.Text }

// Error codes.
const (
	CodeNotConfigured  = "not_configured"
	CodeCredential     = "credential"       // a credential file could not be read or parsed
	CodeConnect        = "connect"          // TCP connect or greeting
	CodeTLS            = "tls"              // handshake failed (e.g. the server certificate didn't verify)
	CodeNoSTARTTLS     = "starttls_missing" // the server didn't offer STARTTLS
	CodeAuthUnsupport  = "auth_unsupported" // the server didn't offer the mechanism
	CodeAuth           = "auth_failed"
	CodeToken          = "token" // the OAuth 2.0 token endpoint
	CodeSender         = "sender_rejected"
	CodeRecipient      = "recipient_rejected"
	CodeMessage        = "message_rejected"
	CodeProtocol       = "protocol"
	CodeInvalidAddress = "invalid_address"
)

// Transport sends one mail through the configured server.
type Transport struct {
	Cfg *config.SMTP
	// Read reads a credential (secrets.Read); tests replace it.
	Read func(name string) ([]byte, error)
	// Tokens fetches and caches the OAuth 2.0 access token (auth oauth2).
	Tokens *TokenSource
	// Dial overrides the TCP dial (tests); nil: net.Dialer.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)

	mu       sync.Mutex
	loaded   bool
	password string
	cert     *tls.Certificate
	roots    *x509.CertPool
	secretsV []string // for scrub
}

// NewTransport returns the transport for cfg (nil: not configured).
func NewTransport(cfg *config.SMTP) *Transport {
	if cfg == nil {
		return nil
	}
	t := &Transport{Cfg: cfg, Read: secrets.Read}
	if cfg.Auth == "oauth2" && cfg.OAuth2 != nil {
		t.Tokens = &TokenSource{Cfg: cfg.OAuth2, Read: func(n string) ([]byte, error) { return t.Read(n) }}
	}
	return t
}

// load reads the credentials and CA files once; a failure is tried again at the next mail.
func (t *Transport) load() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.loaded {
		return nil
	}
	c := t.Cfg
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if c.CAFile != "" {
		b, err := os.ReadFile(c.CAFile)
		if err != nil {
			return &Error{Code: CodeTLS, Text: "ca_file can't be read"}
		}
		if !roots.AppendCertsFromPEM(b) {
			return &Error{Code: CodeTLS, Text: "ca_file holds no PEM certificate"}
		}
	}
	var sec []string
	switch c.Auth {
	case "password":
		b, err := t.Read(c.PasswordCredential)
		if err != nil {
			return &Error{Code: CodeCredential, Text: "password credential " + c.PasswordCredential + " not readable"}
		}
		t.password = strings.TrimRight(string(b), "\r\n")
		secrets.Clear(b)
		if t.password == "" {
			return &Error{Code: CodeCredential, Text: "password credential " + c.PasswordCredential + " is empty"}
		}
		sec = append(sec, t.password)
	case "certificate":
		certPEM, err := os.ReadFile(c.ClientCertFile)
		if err != nil {
			return &Error{Code: CodeCredential, Text: "client_cert_file can't be read"}
		}
		keyPEM, err := t.Read(c.ClientKeyCredential)
		if err != nil {
			return &Error{Code: CodeCredential, Text: "client key credential " + c.ClientKeyCredential + " not readable"}
		}
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		secrets.Clear(keyPEM)
		if err != nil {
			return &Error{Code: CodeCredential, Text: "client certificate and key don't form a pair"}
		}
		t.cert = &pair
	}
	t.roots, t.secretsV, t.loaded = roots, sec, true
	return nil
}

func (t *Transport) tlsConfig() *tls.Config {
	name := t.Cfg.TLSServerName
	if name == "" {
		name = t.Cfg.Host
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: name, RootCAs: t.roots}
	if t.cert != nil {
		tc.Certificates = []tls.Certificate{*t.cert}
	}
	return tc
}

// scrub removes every known secret from s, cuts it to one line of at most 200 bytes.
func (t *Transport) scrub(s string) string {
	t.mu.Lock()
	sec := append([]string(nil), t.secretsV...)
	t.mu.Unlock()
	if t.Tokens != nil {
		sec = append(sec, t.Tokens.secretValues()...)
	}
	for _, v := range sec {
		if len(v) >= 4 {
			s = strings.ReplaceAll(s, v, "[redacted]")
		}
	}
	return oneLine(s, 200)
}

// oneLine replaces control characters with spaces and cuts s to n bytes (on a rune boundary).
func oneLine(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) > n {
		for n > 0 && !utf8RuneStart(s[n]) {
			n--
		}
		s = s[:n] + "…"
	}
	return s
}

func utf8RuneStart(b byte) bool { return b&0xC0 != 0x80 }

// Send delivers one message (headers and body, CRLF lines) to one recipient. With OAuth 2.0, an authentication
// failure with a cached token fetches a new token and tries once more.
func (t *Transport) Send(ctx context.Context, to string, msg []byte) error {
	if t == nil || t.Cfg == nil {
		return &Error{Code: CodeNotConfigured, Text: "notify.smtp is not configured", Permanent: true}
	}
	if !validMailbox(to) {
		return &Error{Code: CodeInvalidAddress, Text: "not a valid e-mail address", Permanent: true}
	}
	if err := t.load(); err != nil {
		return err
	}
	var token string
	var cached bool
	if t.Cfg.Auth == "oauth2" {
		var err error
		if token, cached, err = t.Tokens.Token(ctx, false); err != nil {
			return t.safe(err)
		}
	}
	err := t.sendOnce(ctx, to, msg, token)
	var e *Error
	if t.Cfg.Auth == "oauth2" && cached && errors.As(err, &e) && e.Code == CodeAuth {
		t.Tokens.Invalidate()
		if token, _, err = t.Tokens.Token(ctx, true); err != nil {
			return t.safe(err)
		}
		err = t.sendOnce(ctx, to, msg, token)
	}
	return t.safe(err)
}

// safe makes any error an *Error with a scrubbed text.
func (t *Transport) safe(err error) error {
	if err == nil {
		return nil
	}
	var e *Error
	if !errors.As(err, &e) {
		e = &Error{Code: CodeProtocol, Text: err.Error()}
	}
	return &Error{Code: e.Code, Text: t.scrub(e.Text), Permanent: e.Permanent}
}

// smtpErr words an SMTP reply error of a stage; 5xx replies at MAIL, RCPT and DATA are permanent.
func smtpErr(code string, stage string, err error, permanentOn5xx bool) *Error {
	var te *textproto.Error
	if errors.As(err, &te) {
		return &Error{Code: code, Text: fmt.Sprintf("%s: server replied %d %s", stage, te.Code, te.Msg), Permanent: permanentOn5xx && te.Code >= 500}
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return &Error{Code: code, Text: stage + ": timed out"}
	}
	return &Error{Code: code, Text: stage + ": " + err.Error()}
}

func (t *Transport) sendOnce(ctx context.Context, to string, msg []byte, token string) (err error) {
	c := t.Cfg
	timeout := time.Duration(c.TimeoutS) * time.Second
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	addr := net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
	dial := t.Dial
	if dial == nil {
		dial = (&net.Dialer{Timeout: timeout}).DialContext
	}
	raw, err := dial(ctx, "tcp", addr)
	if err != nil {
		return smtpErr(CodeConnect, "connect to "+addr, err, false)
	}
	defer raw.Close()
	if dl, ok := ctx.Deadline(); ok {
		raw.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	conn := raw
	if c.TLS == "implicit" {
		tc := tls.Client(raw, t.tlsConfig())
		if err := tc.HandshakeContext(ctx); err != nil {
			return &Error{Code: CodeTLS, Text: "TLS handshake with " + addr + ": " + err.Error()}
		}
		conn = tc
	}
	cl, err := smtp.NewClient(conn, c.Host)
	if err != nil {
		return smtpErr(CodeConnect, "greeting", err, false)
	}
	defer cl.Close()
	if err := cl.Hello(c.HELO); err != nil {
		return smtpErr(CodeProtocol, "EHLO", err, false)
	}
	if c.TLS == "starttls" {
		if ok, _ := cl.Extension("STARTTLS"); !ok {
			return &Error{Code: CodeNoSTARTTLS, Text: addr + " doesn't offer STARTTLS; nothing was sent (tls \"starttls\" requires it)"}
		}
		if err := cl.StartTLS(t.tlsConfig()); err != nil {
			var te *textproto.Error
			if errors.As(err, &te) {
				return smtpErr(CodeNoSTARTTLS, "STARTTLS", err, false)
			}
			return &Error{Code: CodeTLS, Text: "TLS handshake with " + addr + ": " + err.Error()}
		}
	}
	if a, err := t.auth(cl, token); err != nil {
		return err
	} else if a != nil {
		if err := cl.Auth(a); err != nil {
			if x, ok := a.(*xoauth2); ok && x.detail != "" {
				return &Error{Code: CodeAuth, Text: "AUTH XOAUTH2 refused: " + x.detail}
			}
			return smtpErr(CodeAuth, "AUTH", err, false)
		}
	}
	if err := cl.Mail(c.From); err != nil {
		return smtpErr(CodeSender, "MAIL FROM", err, false) // the config (from) can be fixed: retried
	}
	if err := cl.Rcpt(to); err != nil {
		return smtpErr(CodeRecipient, "RCPT TO", err, true)
	}
	w, err := cl.Data()
	if err != nil {
		return smtpErr(CodeMessage, "DATA", err, true)
	}
	if _, err := w.Write(msg); err != nil {
		return smtpErr(CodeMessage, "DATA", err, false)
	}
	if err := w.Close(); err != nil {
		return smtpErr(CodeMessage, "end of DATA", err, true)
	}
	cl.Quit() // the mail is accepted; a failing QUIT changes nothing
	return nil
}

// auth picks the SASL mechanism for the configured auth; nil: no AUTH.
func (t *Transport) auth(cl *smtp.Client, token string) (smtp.Auth, error) {
	c := t.Cfg
	ok, mechs := cl.Extension("AUTH")
	has := func(m string) bool {
		for _, x := range strings.Fields(strings.ToUpper(mechs)) {
			if x == m {
				return true
			}
		}
		return false
	}
	switch c.Auth {
	case "password":
		switch {
		case ok && has("PLAIN"):
			return &plainAuth{user: c.Username, pass: t.password}, nil
		case ok && has("LOGIN"):
			return &loginAuth{user: c.Username, pass: t.password}, nil
		}
		return nil, &Error{Code: CodeAuthUnsupport, Text: "the server offers neither AUTH PLAIN nor LOGIN (offered: " + oneLine(mechs, 80) + ")"}
	case "oauth2":
		if ok && has("XOAUTH2") {
			return &xoauth2{user: c.Username, token: token}, nil
		}
		return nil, &Error{Code: CodeAuthUnsupport, Text: "the server doesn't offer AUTH XOAUTH2 (offered: " + oneLine(mechs, 80) + ")"}
	case "certificate":
		if ok && has("EXTERNAL") {
			return externalAuth{}, nil
		}
		return nil, nil // the certificate in the handshake is the login (relay by client certificate)
	}
	return nil, nil
}

// plainAuth is SASL PLAIN (RFC 4616) with an empty authorization identity, over TLS only.
type plainAuth struct{ user, pass string }

func (a *plainAuth) Start(s *smtp.ServerInfo) (string, []byte, error) {
	if !s.TLS {
		return "", nil, &Error{Code: CodeAuth, Text: "refusing to send a password without TLS"}
	}
	return "PLAIN", []byte("\x00" + a.user + "\x00" + a.pass), nil
}

func (a *plainAuth) Next(_ []byte, more bool) ([]byte, error) {
	if more {
		return nil, errors.New("unexpected server challenge")
	}
	return nil, nil
}

// loginAuth is the LOGIN mechanism (draft-murchison-sasl-login): user name, then password, over TLS only.
type loginAuth struct {
	user, pass string
	step       int
}

func (a *loginAuth) Start(s *smtp.ServerInfo) (string, []byte, error) {
	if !s.TLS {
		return "", nil, &Error{Code: CodeAuth, Text: "refusing to send a password without TLS"}
	}
	a.step = 0
	return "LOGIN", nil, nil
}

func (a *loginAuth) Next(from []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	p := strings.ToLower(string(from))
	a.step++
	switch {
	case strings.Contains(p, "user"):
		return []byte(a.user), nil
	case strings.Contains(p, "pass"):
		return []byte(a.pass), nil
	case a.step == 1:
		return []byte(a.user), nil
	case a.step == 2:
		return []byte(a.pass), nil
	}
	return nil, errors.New("unexpected server challenge")
}

// xoauth2 is SASL XOAUTH2 (Google, Microsoft): "user=" user ^A "auth=Bearer " token ^A ^A. A refusal comes as a
// 334 challenge with a JSON status, answered with an empty line; the server then replies 535.
type xoauth2 struct {
	user, token string
	detail      string
}

// XOAUTH2 returns the initial client response of SASL XOAUTH2 (before base64).
func XOAUTH2(user, token string) []byte {
	return []byte("user=" + user + "\x01auth=Bearer " + token + "\x01\x01")
}

func (a *xoauth2) Start(s *smtp.ServerInfo) (string, []byte, error) {
	if !s.TLS {
		return "", nil, &Error{Code: CodeAuth, Text: "refusing to send a token without TLS"}
	}
	return "XOAUTH2", XOAUTH2(a.user, a.token), nil
}

func (a *xoauth2) Next(from []byte, more bool) ([]byte, error) {
	if more {
		a.detail = oneLine(string(from), 160) // e.g. {"status":"401","schemes":"bearer","scope":"..."}
		return []byte{}, nil
	}
	return nil, nil
}

// externalAuth is SASL EXTERNAL (RFC 4422 appendix A): the identity is the TLS client certificate; the
// authorization identity is empty.
type externalAuth struct{}

func (externalAuth) Start(s *smtp.ServerInfo) (string, []byte, error) {
	if !s.TLS {
		return "", nil, &Error{Code: CodeAuth, Text: "EXTERNAL needs TLS"}
	}
	return "EXTERNAL", nil, nil
}

func (externalAuth) Next(_ []byte, more bool) ([]byte, error) {
	if more {
		return []byte{}, nil
	}
	return nil, nil
}
