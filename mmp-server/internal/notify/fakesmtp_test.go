// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package notify

// An in-process ESMTP server for the tests: EHLO, STARTTLS (with a test CA), implicit TLS, AUTH PLAIN, LOGIN,
// XOAUTH2 and EXTERNAL (the verified client certificate), MAIL, RCPT, DATA, RSET, NOOP, QUIT.

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// testPKI is a CA with a server certificate for mail.example.com and a client certificate.
type testPKI struct {
	caPEM      []byte
	caFile     string
	server     tls.Certificate
	clientCert []byte // PEM
	clientKey  []byte // PEM
	clientFile string
	pool       *x509.CertPool
}

func mkKey(t *testing.T) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newPKI(t *testing.T, serverName string) *testPKI {
	t.Helper()
	caKey := mkKey(t)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test mail CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	leaf := func(n int64, cn string, usage x509.ExtKeyUsage, dns []string) ([]byte, []byte) {
		k := mkKey(t)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(n), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour),
			NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}, DNSNames: dns}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		kb, _ := x509.MarshalECPrivateKey(k)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
	}
	p := &testPKI{caPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), pool: x509.NewCertPool()}
	p.pool.AddCert(caCert)
	sc, sk := leaf(2, serverName, x509.ExtKeyUsageServerAuth, []string{serverName})
	if p.server, err = tls.X509KeyPair(sc, sk); err != nil {
		t.Fatal(err)
	}
	p.clientCert, p.clientKey = leaf(3, "mmp.example.com", x509.ExtKeyUsageClientAuth, nil)
	dir := t.TempDir()
	p.caFile, p.clientFile = filepath.Join(dir, "ca.pem"), filepath.Join(dir, "client.pem")
	os.WriteFile(p.caFile, p.caPEM, 0o600)
	os.WriteFile(p.clientFile, p.clientCert, 0o600)
	return p
}

// fakeMail is one accepted message.
type fakeMail struct {
	From, To, Data, Identity string
}

// fakeSMTP is the server.
type fakeSMTP struct {
	t        *testing.T
	ln       net.Listener
	pki      *testPKI
	StartTLS bool     // offer STARTTLS
	Implicit bool     // TLS from the first byte
	Mechs    []string // AUTH mechanisms offered (after TLS)
	Users    map[string]string
	// Tokens are the valid XOAUTH2 tokens, by user.
	Tokens map[string]map[string]bool
	// RequireAuth: MAIL needs AUTH, or (RelayByCert) a verified client certificate.
	RequireAuth, RelayByCert bool
	RejectRcpt               map[string]string // address → reply
	MaxTLS                   uint16
	EchoSecretOnFail         bool // the 535 reply repeats what the client sent (a badly behaved server)

	mu    sync.Mutex
	mails []fakeMail
	cmds  []string
	conns int
}

func newFake(t *testing.T, p *testPKI) *fakeSMTP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSMTP{t: t, ln: ln, pki: p, StartTLS: true, Users: map[string]string{}, Tokens: map[string]map[string]bool{}, RejectRcpt: map[string]string{}}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.conns++
			f.mu.Unlock()
			go f.serve(c)
		}
	}()
	return f
}

// dial connects to the fake whatever the host name (the config says mail.example.com).
func (f *fakeSMTP) dial(ctx context.Context, network, _ string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, f.ln.Addr().String())
}

func (f *fakeSMTP) Mails() []fakeMail {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fakeMail(nil), f.mails...)
}

func (f *fakeSMTP) Commands() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.cmds...)
}

func (f *fakeSMTP) tlsConfig() *tls.Config {
	c := &tls.Config{Certificates: []tls.Certificate{f.pki.server}, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: f.pki.pool}
	if f.MaxTLS != 0 {
		c.MinVersion, c.MaxVersion = tls.VersionTLS10, f.MaxTLS
	}
	return c
}

func (f *fakeSMTP) serve(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	isTLS := false
	if f.Implicit {
		tc := tls.Server(c, f.tlsConfig())
		if tc.Handshake() != nil {
			return
		}
		c, isTLS = tc, true
	}
	r, w := bufio.NewReader(c), bufio.NewWriter(c)
	say := func(s string) { w.WriteString(s + "\r\n"); w.Flush() }
	read := func() (string, bool) {
		l, err := r.ReadString('\n')
		if err != nil {
			return "", false
		}
		return strings.TrimRight(l, "\r\n"), true
	}
	peer := func() string { // the verified client certificate's CN
		if tc, ok := c.(*tls.Conn); ok {
			if st := tc.ConnectionState(); len(st.VerifiedChains) > 0 {
				return st.PeerCertificates[0].Subject.CommonName
			}
		}
		return ""
	}
	say("220 mail.example.com ESMTP fake")
	var identity, from string
	var rcpts []string
	for {
		line, ok := read()
		if !ok {
			return
		}
		f.mu.Lock()
		f.cmds = append(f.cmds, line)
		f.mu.Unlock()
		verb, arg, _ := strings.Cut(line, " ")
		switch strings.ToUpper(verb) {
		case "EHLO":
			ext := []string{"mail.example.com hello " + arg, "8BITMIME"}
			if f.StartTLS && !isTLS {
				ext = append(ext, "STARTTLS")
			}
			if len(f.Mechs) > 0 && isTLS {
				ext = append(ext, "AUTH "+strings.Join(f.Mechs, " "))
			}
			for i, e := range ext {
				sep := "-"
				if i == len(ext)-1 {
					sep = " "
				}
				say("250" + sep + e)
			}
		case "HELO", "NOOP":
			say("250 ok")
		case "RSET":
			from, rcpts = "", nil
			say("250 ok")
		case "STARTTLS":
			if !f.StartTLS || isTLS {
				say("502 not offered")
				continue
			}
			say("220 go ahead")
			tc := tls.Server(c, f.tlsConfig())
			if tc.Handshake() != nil {
				return
			}
			c, isTLS = tc, true
			r, w = bufio.NewReader(c), bufio.NewWriter(c)
			identity, from, rcpts = "", "", nil
		case "AUTH":
			mech, initial, _ := strings.Cut(arg, " ")
			mech = strings.ToUpper(mech)
			offered := false
			for _, m := range f.Mechs {
				offered = offered || m == mech
			}
			if !isTLS || !offered {
				say("504 5.5.4 mechanism not available")
				continue
			}
			resp := func(challenge string) (string, bool) {
				if initial != "" {
					s := initial
					initial = ""
					return s, true
				}
				say("334 " + challenge)
				return read()
			}
			dec := func(s string) string { b, _ := base64.StdEncoding.DecodeString(s); return string(b) }
			fail := func(sent string) {
				if f.EchoSecretOnFail {
					say("535 5.7.8 credentials rejected: " + sent)
				} else {
					say("535 5.7.8 Authentication credentials invalid")
				}
			}
			switch mech {
			case "PLAIN":
				s, ok := resp("")
				if !ok {
					return
				}
				p := strings.Split(dec(s), "\x00")
				if len(p) == 3 && f.Users[p[1]] != "" && f.Users[p[1]] == p[2] {
					identity = p[1]
					say("235 2.7.0 Authentication successful")
				} else {
					fail(dec(s))
				}
			case "LOGIN":
				u, ok := resp("VXNlcm5hbWU6")
				if !ok {
					return
				}
				say("334 UGFzc3dvcmQ6")
				pw, ok := read()
				if !ok {
					return
				}
				if f.Users[dec(u)] != "" && f.Users[dec(u)] == dec(pw) {
					identity = dec(u)
					say("235 2.7.0 Authentication successful")
				} else {
					fail(dec(pw))
				}
			case "XOAUTH2":
				s, ok := resp("")
				if !ok {
					return
				}
				raw := dec(s)
				var user, tok string
				for _, kv := range strings.Split(raw, "\x01") {
					if v, ok := strings.CutPrefix(kv, "user="); ok {
						user = v
					}
					if v, ok := strings.CutPrefix(kv, "auth=Bearer "); ok {
						tok = v
					}
				}
				f.mu.Lock()
				valid := strings.HasSuffix(raw, "\x01\x01") && f.Tokens[user][tok]
				f.mu.Unlock()
				if valid {
					identity = user
					say("235 2.7.0 Authentication successful")
					continue
				}
				say("334 " + base64.StdEncoding.EncodeToString([]byte(`{"status":"401","schemes":"bearer","scope":"https://outlook.office365.com/.default"}`)))
				if _, ok := read(); !ok {
					return
				}
				fail(raw)
			case "EXTERNAL":
				s, ok := resp("")
				if !ok {
					return
				}
				if s != "" && s != "=" {
					say("535 5.7.8 authorization identity not supported")
					continue
				}
				if cn := peer(); cn != "" {
					identity = cn
					say("235 2.7.0 Authentication successful")
				} else {
					say("535 5.7.8 no client certificate")
				}
			}
		case "MAIL":
			if f.RequireAuth && identity == "" && !(f.RelayByCert && peer() != "") {
				say("530 5.7.0 Authentication required")
				continue
			}
			from = strings.TrimSuffix(strings.TrimPrefix(strings.Fields(arg)[0], "FROM:<"), ">")
			say("250 2.1.0 ok")
		case "RCPT":
			if from == "" {
				say("503 5.5.1 MAIL first")
				continue
			}
			to := strings.TrimSuffix(strings.TrimPrefix(arg, "TO:<"), ">")
			if rep := f.RejectRcpt[to]; rep != "" {
				say(rep)
				continue
			}
			rcpts = append(rcpts, to)
			say("250 2.1.5 ok")
		case "DATA":
			if len(rcpts) == 0 {
				say("503 5.5.1 RCPT first")
				continue
			}
			say("354 go ahead")
			var b strings.Builder
			for {
				l, ok := read()
				if !ok {
					return
				}
				if l == "." {
					break
				}
				b.WriteString(strings.TrimPrefix(l, ".") + "\r\n")
			}
			id := identity
			if id == "" {
				id = peer()
			}
			f.mu.Lock()
			for _, to := range rcpts {
				f.mails = append(f.mails, fakeMail{From: from, To: to, Data: b.String(), Identity: id})
			}
			f.mu.Unlock()
			from, rcpts = "", nil
			say("250 2.0.0 queued")
		case "QUIT":
			say("221 bye")
			return
		case "*":
			say("501 5.0.0 cancelled")
		default:
			say("500 5.5.2 unknown command")
		}
	}
}
