// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package notify

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"time"
)

// DisplayName is the From display name of every mail.
const DisplayName = "ManageMyPrem"

// ErrAddress is an address that isn't a bare ASCII user@domain.
var ErrAddress = errors.New("notify: not a valid e-mail address (a bare user@domain, no display name)")

// ValidAddress checks an address for a recipient or a test mail and returns it trimmed: a bare ASCII address as
// net/mail reads it, at most 254 bytes, no display name, no spaces or control characters (so it can never carry a
// header or an SMTP command).
func ValidAddress(s string) (string, error) {
	s = strings.TrimSpace(s)
	if !validMailbox(s) {
		return "", ErrAddress
	}
	return s, nil
}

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

// headerText makes s safe for a header value: control characters (CR and LF included) become spaces, runs of
// spaces collapse, and it is cut to n bytes.
func headerText(s string, n int) string {
	return strings.Join(strings.Fields(oneLine(s, n)), " ")
}

// Message is one mail before it is put on the wire.
type Message struct {
	From, To, Subject, Body string
}

// Bytes renders the message: UTF-8 plain text, quoted-printable, CRLF lines, with Date and Message-ID set now. The
// From and To headers come from validated addresses, the subject is cleaned of control characters and encoded as an
// RFC 2047 word when it isn't ASCII, so no part can start a new header.
func (m Message) Bytes(now time.Time) ([]byte, error) {
	if !validMailbox(m.From) || !validMailbox(m.To) {
		return nil, ErrAddress
	}
	var id [12]byte
	rand.Read(id[:])
	domain := m.From[strings.LastIndexByte(m.From, '@')+1:]
	var b bytes.Buffer
	h := func(k, v string) { b.WriteString(k + ": " + v + "\r\n") }
	h("From", (&mail.Address{Name: DisplayName, Address: m.From}).String())
	h("To", "<"+m.To+">")
	h("Subject", mime.QEncoding.Encode("utf-8", headerText(m.Subject, 200)))
	h("Date", now.UTC().Format(time.RFC1123Z))
	h("Message-ID", "<"+hex.EncodeToString(id[:])+"."+now.UTC().Format("20060102150405")+"@"+domain+">")
	h("MIME-Version", "1.0")
	h("Content-Type", "text/plain; charset=utf-8")
	h("Content-Transfer-Encoding", "quoted-printable")
	h("Auto-Submitted", "auto-generated") // RFC 3834: no auto-replies
	h("X-Auto-Response-Suppress", "All")
	b.WriteString("\r\n")
	body := strings.ReplaceAll(strings.ReplaceAll(m.Body, "\r\n", "\n"), "\r", "\n")
	qp := quotedprintable.NewWriter(&b)
	for i, line := range strings.Split(body, "\n") {
		if i > 0 {
			qp.Write([]byte("\r\n"))
		}
		qp.Write([]byte(line))
	}
	if err := qp.Close(); err != nil {
		return nil, err
	}
	b.WriteString("\r\n")
	return b.Bytes(), nil
}
