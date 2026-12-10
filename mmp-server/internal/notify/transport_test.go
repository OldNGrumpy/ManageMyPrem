// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package notify

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"mmp/server/internal/config"
)

const (
	testPassword = "pw-Very-Secret-4711"
	testSecret   = "cs-Client-Secret-0815"
)

// creds is the credential store of the tests.
func creds(p *testPKI) func(string) ([]byte, error) {
	return func(name string) ([]byte, error) {
		switch name {
		case "mmp-smtp-password":
			return []byte(testPassword + "\n"), nil
		case "mmp-smtp-oauth2":
			return []byte(testSecret + "\n"), nil
		case "mmp-smtp-client-key":
			return append([]byte(nil), p.clientKey...), nil
		}
		return nil, fmt.Errorf("secrets: credential %s not found", name)
	}
}

func baseCfg(p *testPKI) *config.SMTP {
	return &config.SMTP{Host: "mail.example.com", Port: 587, TLS: "starttls", CAFile: p.caFile, From: "mmp@example.com", HELO: "mmp.example.com",
		Auth: "none", TimeoutS: 10}
}

func transport(f *fakeSMTP, c *config.SMTP) *Transport {
	tr := NewTransport(c)
	tr.Read = creds(f.pki)
	tr.Dial = f.dial
	return tr
}

func testMsg(t *testing.T, to string) []byte {
	t.Helper()
	b, err := Message{From: "mmp@example.com", To: to, Subject: "Hello", Body: "Body line one.\nLine two: åäö."}.Bytes(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func wantCode(t *testing.T, err error, code string) *Error {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) || e.Code != code {
		t.Fatalf("error %v, want code %s", err, code)
	}
	return e
}

func noSecret(t *testing.T, what, s string) {
	t.Helper()
	for _, sec := range []string{testPassword, testSecret, "tok-", "PRIVATE KEY", base64.StdEncoding.EncodeToString([]byte("\x00ops@example.com\x00" + testPassword))} {
		if strings.Contains(s, sec) {
			t.Errorf("%s holds a secret (%q): %s", what, sec, s)
		}
	}
}

// Auth none over STARTTLS: the server certificate verifies through ca_file, the mail arrives with its headers.
func TestAuthNoneSTARTTLS(t *testing.T) {
	p := newPKI(t, "mail.example.com")
	f := newFake(t, p)
	tr := transport(f, baseCfg(p))
	if err := tr.Send(context.Background(), "ops@example.com", testMsg(t, "ops@example.com")); err != nil {
		t.Fatal(err)
	}
	m := f.Mails()
	if len(m) != 1 || m[0].From != "mmp@example.com" || m[0].To != "ops@example.com" {
		t.Fatalf("mails %+v", m)
	}
	for _, h := range []string{"From: \"ManageMyPrem\" <mmp@example.com>\r\n", "To: <ops@example.com>\r\n", "Subject: Hello\r\n", "MIME-Version: 1.0\r\n",
		"Content-Type: text/plain; charset=utf-8\r\n", "Content-Transfer-Encoding: quoted-printable\r\n", "Message-ID: <", "@example.com>\r\n", "Date: ",
		"Line two: =C3=A5=C3=A4=C3=B6."} {
		if !strings.Contains(m[0].Data, h) {
			t.Errorf("message lacks %q:\n%s", h, m[0].Data)
		}
	}
	cmds := strings.Join(f.Commands(), "\n")
	if !strings.Contains(cmds, "STARTTLS") || strings.Contains(cmds, "AUTH") || !strings.Contains(cmds, "EHLO mmp.example.com") {
		t.Errorf("commands:\n%s", cmds)
	}
}

// STARTTLS is required: a server that doesn't offer it gets nothing (not even MAIL FROM); tls none with plaintext
// sends in the clear.
func TestSTARTTLSRequired(t *testing.T) {
	p := newPKI(t, "mail.example.com")
	f := newFake(t, p)
	f.StartTLS = false
	err := transport(f, baseCfg(p)).Send(context.Background(), "ops@example.com", testMsg(t, "ops@example.com"))
	wantCode(t, err, CodeNoSTARTTLS)
	for _, c := range f.Commands() {
		if strings.HasPrefix(c, "MAIL") {
			t.Fatalf("MAIL sent without TLS: %v", f.Commands())
		}
	}
	c := baseCfg(p)
	c.TLS, c.Plaintext, c.Port = "none", true, 25
	if err := transport(f, c).Send(context.Background(), "ops@example.com", testMsg(t, "ops@example.com")); err != nil {
		t.Fatal(err)
	}
	if len(f.Mails()) != 1 {
		t.Fatal("plaintext mail not sent")
	}
}

func TestImplicitTLS(t *testing.T) {
	p := newPKI(t, "mail.example.com")
	f := newFake(t, p)
	f.Implicit, f.StartTLS = true, false
	c := baseCfg(p)
	c.TLS, c.Port = "implicit", 465
	if err := transport(f, c).Send(context.Background(), "ops@example.com", testMsg(t, "ops@example.com")); err != nil {
		t.Fatal(err)
	}
	if len(f.Mails()) != 1 {
		t.Fatal("not sent")
	}
}

// A server certificate that doesn't verify (another CA, another name, no ca_file for a private CA) or TLS below 1.2
// is refused.
func TestBadServerCert(t *testing.T) {
	p := newPKI(t, "mail.example.com")
	other := newPKI(t, "mail.example.com")
	f := newFake(t, p)
	c := baseCfg(p)
	c.CAFile = other.caFile
	wantCode(t, transport(f, c).Send(context.Background(), "ops@example.com", testMsg(t, "ops@example.com")), CodeTLS)
	c = baseCfg(p)
	c.TLSServerName = "other.example.com"
	wantCode(t, transport(f, c).Send(context.Background(), "ops@example.com", testMsg(t, "ops@example.com")), CodeTLS)
	c = baseCfg(p)
	c.CAFile = ""
	wantCode(t, transport(f, c).Send(context.Background(), "ops@example.com", testMsg(t, "ops@example.com")), CodeTLS)
	f.MaxTLS = 0x0302 // TLS 1.1
	wantCode(t, transport(f, baseCfg(p)).Send(context.Background(), "ops@example.com", testMsg(t, "ops@example.com")), CodeTLS)
	if len(f.Mails()) != 0 {
		t.Fatal("mail sent over an unverified connection")
	}
}

// Username and password: AUTH PLAIN when offered, else LOGIN; a wrong password is auth_failed without the password
// in the error, even when the server echoes it.
func TestPasswordAuth(t *testing.T) {
	p := newPKI(t, "mail.example.com")
	f := newFake(t, p)
	f.RequireAuth = true
	f.Users["ops-relay"] = testPassword
	c := baseCfg(p)
	c.Auth, c.Username, c.PasswordCredential = "password", "ops-relay", "mmp-smtp-password"
	for _, mechs := range [][]string{{"PLAIN", "LOGIN"}, {"LOGIN"}} {
		f.Mechs = mechs
		if err := transport(f, c).Send(context.Background(), "ops@example.com", testMsg(t, "ops@example.com")); err != nil {
			t.Fatalf("%v: %v", mechs, err)
		}
		cmds := strings.Join(f.Commands(), "\n")
		if !strings.Contains(cmds, "AUTH "+mechs[0]) {
			t.Errorf("%v: commands %s", mechs, cmds)
		}
	}
	if m := f.Mails(); len(m) != 2 || m[0].Identity != "ops-relay" || m[1].Identity != "ops-relay" {
		t.Fatalf("mails %+v", m)
	}
	f.Users["ops-relay"] = "another"
	f.EchoSecretOnFail = true
	for _, mechs := range [][]string{{"PLAIN"}, {"LOGIN"}} {
		f.Mechs = mechs
		err := transport(f, c).Send(context.Background(), "ops@example.com", testMsg(t, "ops@example.com"))
		e := wantCode(t, err, CodeAuth)
		noSecret(t, "error", e.Error())
		if !strings.Contains(e.Text, "[redacted]") {
			t.Errorf("echoed password not redacted: %s", e.Text)
		}
	}
	f.Mechs = []string{"CRAM-MD5"}
	wantCode(t, transport(f, c).Send(context.Background(), "ops@example.com", testMsg(t, "ops@example.com")), CodeAuthUnsupport)
	// A missing credential is named, nothing more.
	c2 := *c
	c2.PasswordCredential = "missing"
	e := wantCode(t, transport(f, &c2).Send(context.Background(), "ops@example.com", testMsg(t, "ops@example.com")), CodeCredential)
	if !strings.Contains(e.Text, "missing") {
		t.Error(e)
	}
}

func TestXOAUTH2Format(t *testing.T) {
	got := string(XOAUTH2("mmp@example.com", "abc.def"))
	if got != "user=mmp@example.com\x01auth=Bearer abc.def\x01\x01" {
		t.Fatalf("%q", got)
	}
}

// tokenServer is a client-credentials endpoint that hands out tok-1, tok-2, ...
type tokenServer struct {
	*httptest.Server
	mu     sync.Mutex
	n      int
	status int
	forms  []string
	basic  []string
}

func newTokenServer(t *testing.T, expires any) *tokenServer {
	ts := &tokenServer{status: 200}
	ts.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		ts.mu.Lock()
		defer ts.mu.Unlock()
		ts.forms = append(ts.forms, r.PostForm.Encode())
		u, pw, _ := r.BasicAuth()
		ts.basic = append(ts.basic, u+":"+pw)
		w.Header().Set("Content-Type", "application/json")
		if ts.status != 200 {
			w.WriteHeader(ts.status)
			fmt.Fprint(w, `{"error":"invalid_client","error_description":"AADSTS7000215: Invalid client secret provided.\r\nTrace ID: x"}`)
			return
		}
		if r.PostForm.Get("grant_type") != "client_credentials" {
			w.WriteHeader(400)
			return
		}
		ts.n++
		json.NewEncoder(w).Encode(map[string]any{"access_token": fmt.Sprintf("tok-%d", ts.n), "token_type": "Bearer", "expires_in": expires})
	}))
	t.Cleanup(ts.Close)
	return ts
}

// OAuth 2.0 client credentials → XOAUTH2: the token is fetched once and cached; a refused cached token is replaced
// once; a token endpoint failure is a token error without the secret.
func TestOAuth2(t *testing.T) {
	p := newPKI(t, "mail.example.com")
	f := newFake(t, p)
	f.RequireAuth = true
	f.Mechs = []string{"LOGIN", "XOAUTH2"}
	ts := newTokenServer(t, "3599") // Entra v1 sends a string
	c := baseCfg(p)
	c.Auth, c.Username = "oauth2", "mmp@example.com"
	c.OAuth2 = &config.SMTPOAuth2{TokenURL: ts.URL + "/tenant/oauth2/v2.0/token", ClientID: "app-id", ClientSecretCredential: "mmp-smtp-oauth2",
		Scope: "https://outlook.office365.com/.default", ClientAuth: "post"}
	tr := transport(f, c)
	tr.Tokens.HTTP = ts.Client()
	clock := time.Now()
	tr.Tokens.Now = func() time.Time { return clock }
	f.Tokens["mmp@example.com"] = map[string]bool{"tok-1": true, "tok-2": true, "tok-3": true}
	send := func() error { return tr.Send(context.Background(), "ops@example.com", testMsg(t, "ops@example.com")) }
	if err := send(); err != nil {
		t.Fatal(err)
	}
	if err := send(); err != nil {
		t.Fatal(err)
	}
	if tr.Tokens.Fetches() != 1 {
		t.Fatalf("token fetched %d times, want 1 (cached)", tr.Tokens.Fetches())
	}
	if form := ts.forms[0]; !strings.Contains(form, "client_id=app-id") || !strings.Contains(form, "scope=https%3A%2F%2Foutlook.office365.com%2F.default") ||
		!strings.Contains(form, "grant_type=client_credentials") || !strings.Contains(form, "client_secret=") {
		t.Errorf("token request %s", form)
	}
	// Expiry: refetched one minute before.
	clock = clock.Add(3599*time.Second - 59*time.Second)
	if err := send(); err != nil || tr.Tokens.Fetches() != 2 {
		t.Fatalf("after expiry: %v, %d fetches", err, tr.Tokens.Fetches())
	}
	// The server revokes the cached token (tok-2): one 535, a new token, one retry.
	delete(f.Tokens["mmp@example.com"], "tok-2")
	if err := send(); err != nil || tr.Tokens.Fetches() != 3 {
		t.Fatalf("refresh after 535: %v, %d fetches", err, tr.Tokens.Fetches())
	}
	// Every token refused: exactly one refresh, then auth_failed with the server's status, no token in the text.
	f.Tokens["mmp@example.com"] = map[string]bool{}
	err := send()
	e := wantCode(t, err, CodeAuth)
	if tr.Tokens.Fetches() != 4 || !strings.Contains(e.Text, `"status":"401"`) {
		t.Fatalf("%v, %d fetches", e, tr.Tokens.Fetches())
	}
	noSecret(t, "error", e.Error())
	if n := len(f.Mails()); n != 4 {
		t.Fatalf("%d mails", n)
	}
	// The token endpoint refuses the client: a token error, the provider's code, never the secret.
	ts.status = 401
	tr.Tokens.Invalidate()
	e = wantCode(t, send(), CodeToken)
	if !strings.Contains(e.Text, "HTTP 401: invalid_client") || !strings.Contains(e.Text, "AADSTS7000215") || strings.Contains(e.Text, "Trace") {
		t.Errorf("token error text %q", e.Text)
	}
	noSecret(t, "error", e.Error())
	// client_auth basic: the secret goes in the Authorization header, not the form.
	ts.status = 200
	c.OAuth2.ClientAuth = "basic"
	tr2 := transport(f, c)
	tr2.Tokens.HTTP = ts.Client()
	f.Tokens["mmp@example.com"] = map[string]bool{"tok-5": true} // tok-1..tok-4 went above
	if err := tr2.Send(context.Background(), "ops@example.com", testMsg(t, "ops@example.com")); err != nil {
		t.Fatal(err)
	}
	last := len(ts.forms) - 1
	if strings.Contains(ts.forms[last], "client_secret") || ts.basic[last] != "app-id:"+testSecret {
		t.Errorf("basic: form %s, basic %s", ts.forms[last], ts.basic[last])
	}
	// No XOAUTH2 offered.
	f.Mechs = []string{"PLAIN"}
	wantCode(t, tr2.Send(context.Background(), "ops@example.com", testMsg(t, "ops@example.com")), CodeAuthUnsupport)
}

// Client certificate: SASL EXTERNAL when offered (the identity is the certificate), otherwise the certificate alone
// opens the relay; without a certificate the relay refuses.
func TestCertificateAuth(t *testing.T) {
	p := newPKI(t, "mail.example.com")
	f := newFake(t, p)
	f.RequireAuth, f.RelayByCert = true, true
	c := baseCfg(p)
	c.Auth, c.ClientCertFile, c.ClientKeyCredential = "certificate", p.clientFile, "mmp-smtp-client-key"
	f.Mechs = []string{"EXTERNAL", "PLAIN"}
	if err := transport(f, c).Send(context.Background(), "ops@example.com", testMsg(t, "ops@example.com")); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(f.Commands(), "\n"), "AUTH EXTERNAL") {
		t.Errorf("no AUTH EXTERNAL: %v", f.Commands())
	}
	f.Mechs = nil
	if err := transport(f, c).Send(context.Background(), "ops@example.com", testMsg(t, "ops@example.com")); err != nil {
		t.Fatal(err)
	}
	m := f.Mails()
	if len(m) != 2 || m[0].Identity != "mmp.example.com" || m[1].Identity != "mmp.example.com" {
		t.Fatalf("mails %+v", m)
	}
	// Without the certificate (auth none) the relay refuses: a sender error.
	wantCode(t, transport(f, baseCfg(p)).Send(context.Background(), "ops@example.com", testMsg(t, "ops@example.com")), CodeSender)
	// A key that doesn't match the certificate.
	other := newPKI(t, "x")
	c2 := *c
	c2.ClientCertFile = other.clientFile
	wantCode(t, transport(f, &c2).Send(context.Background(), "ops@example.com", testMsg(t, "ops@example.com")), CodeCredential)
}

// A refused recipient is permanent; a server that isn't there is not.
func TestPermanence(t *testing.T) {
	p := newPKI(t, "mail.example.com")
	f := newFake(t, p)
	f.RejectRcpt["nobody@example.com"] = "550 5.1.1 no such user"
	f.RejectRcpt["full@example.com"] = "452 4.2.2 mailbox full"
	e := wantCode(t, transport(f, baseCfg(p)).Send(context.Background(), "nobody@example.com", testMsg(t, "nobody@example.com")), CodeRecipient)
	if !e.Permanent {
		t.Error("550 not permanent")
	}
	e = wantCode(t, transport(f, baseCfg(p)).Send(context.Background(), "full@example.com", testMsg(t, "full@example.com")), CodeRecipient)
	if e.Permanent {
		t.Error("452 permanent")
	}
	f.ln.Close()
	e = wantCode(t, transport(f, baseCfg(p)).Send(context.Background(), "ops@example.com", testMsg(t, "ops@example.com")), CodeConnect)
	if e.Permanent {
		t.Error("connect permanent")
	}
}

// Header injection: addresses are validated, subjects lose their line breaks, body lines can't end the headers.
func TestHeaderInjection(t *testing.T) {
	for _, bad := range []string{"ops@example.com\r\nBcc: x@example.com", "ops@example.com\nBcc: x@example.com", "Ops <ops@example.com>",
		"ops@example.com, x@example.com", "<ops@example.com>", "ops", "@example.com", "ops@", "öps@example.com", "ops @example.com",
		"ops@example.com>\r\nRCPT TO:<x@example.com", strings.Repeat("a", 250) + "@example.com", ""} {
		if _, err := ValidAddress(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
		if _, err := (Message{From: "mmp@example.com", To: bad, Subject: "s", Body: "b"}).Bytes(time.Now()); err == nil {
			t.Errorf("message to %q built", bad)
		}
	}
	if a, err := ValidAddress("  ops+mmp@example.com "); err != nil || a != "ops+mmp@example.com" {
		t.Errorf("good address: %q %v", a, err)
	}
	b, err := Message{From: "mmp@example.com", To: "ops@example.com", Subject: "x\r\nBcc: evil@example.com\r\n\r\nbody", Body: "a\r\n.\r\nb\n\nBcc: y@example.com"}.Bytes(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	head, body, _ := strings.Cut(string(b), "\r\n\r\n")
	for _, l := range strings.Split(head, "\r\n") {
		if strings.HasPrefix(strings.ToLower(l), "bcc") {
			t.Errorf("injected header line %q", l)
		}
	}
	if !strings.Contains(head, "Subject: x Bcc: evil@example.com body\r\n") {
		t.Errorf("subject: %s", head)
	}
	if !strings.Contains(body, "Bcc: y@example.com") {
		t.Errorf("body %q", body)
	}
	// A UTF-8 subject is an encoded word.
	b, _ = Message{From: "mmp@example.com", To: "ops@example.com", Subject: "Fel på värd", Body: ""}.Bytes(time.Now())
	if !strings.Contains(string(b), "Subject: =?utf-8?q?Fel_p=C3=A5_v=C3=A4rd?=\r\n") {
		t.Errorf("encoded subject: %s", b)
	}
	// The transport refuses a bad recipient before connecting.
	p := newPKI(t, "mail.example.com")
	f := newFake(t, p)
	wantCode(t, transport(f, baseCfg(p)).Send(context.Background(), "a@example.com\r\nDATA", []byte("x")), CodeInvalidAddress)
	// The fake saw the dot-stuffed line as a single dot only inside the body, the message ended where it should.
	b, _ = Message{From: "mmp@example.com", To: "ops@example.com", Subject: "dot", Body: "before\n.\nafter"}.Bytes(time.Now())
	if err := transport(f, baseCfg(p)).Send(context.Background(), "ops@example.com", b); err != nil {
		t.Fatal(err)
	}
	if m := f.Mails(); len(m) != 1 || !strings.Contains(m[0].Data, "before\r\n.\r\nafter") {
		t.Fatalf("dot line: %+v", m)
	}
}
