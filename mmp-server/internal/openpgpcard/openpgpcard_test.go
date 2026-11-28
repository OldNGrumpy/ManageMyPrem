// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package openpgpcard

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// apduKey is a command without its Le: header and data (case 1-4, short or extended).
func apduKey(b []byte) string {
	h := hex.EncodeToString(b[:4])
	switch {
	case len(b) <= 5: // no data (Le only, or nothing)
		return h
	case b[4] != 0:
		return h + "/" + hex.EncodeToString(b[5:5+int(b[4])])
	case len(b) == 7: // extended Le only
		return h
	default:
		n := int(binary.BigEndian.Uint16(b[5:7]))
		return h + "/" + hex.EncodeToString(b[7:7+n])
	}
}

// replay answers commands from recorded exchanges, matched on header and data (Le may differ).
type replay struct {
	t    *testing.T
	resp map[string][]byte
	sent []string
}

func (r *replay) Transmit(apdu []byte) ([]byte, error) {
	k := apduKey(apdu)
	r.sent = append(r.sent, hex.EncodeToString(apdu))
	if v, ok := r.resp[k]; ok {
		return v, nil
	}
	if strings.HasPrefix(k, "00ca") { // other GET DATA: not on this card
		return []byte{0x6a, 0x88}, nil
	}
	r.t.Fatalf("unrecorded command %X", apdu)
	return nil, nil
}
func (r *replay) Close() error     { return nil }
func (r *replay) Begin() error     { return nil }
func (r *replay) End() error       { return nil }
func (r *replay) Reconnect() error { return nil }

func loadRecording(t *testing.T) (map[string][]byte, [][2][]byte) {
	f, err := os.Open("testdata/yk-5.4.3-eddsa.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	m := map[string][]byte{}
	var all [][2][]byte
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<16), 1<<16)
	for sc.Scan() {
		l := sc.Text()
		if l == "" || l[0] == '#' {
			continue
		}
		c, r, _ := strings.Cut(l, " ")
		cb, _ := hex.DecodeString(c)
		rb, _ := hex.DecodeString(r)
		m[apduKey(cb)] = rb // later lines win: the application data after key generation
		all = append(all, [2][]byte{cb, rb})
	}
	return m, all
}

// The YubiKey's EdDSA signature (PSO: COMPUTE DIGITAL SIGNATURE, recorded) is a standard Ed25519 signature over the
// raw data sent, verified with crypto/ed25519 against the public key the card returned at generation; Card.Sign
// sends the same APDUs (header and data) and accepts those answers.
func TestRecordedYubiKey(t *testing.T) {
	m, all := loadRecording(t)
	var pub ed25519.PublicKey
	var psos [][2][]byte
	for _, e := range all {
		switch {
		case bytes.HasPrefix(e[0], []byte{0x00, 0x47, 0x80}):
			var err error
			if pub, err = parsePublic(e[1][:len(e[1])-2]); err != nil {
				t.Fatal(err)
			}
		case bytes.HasPrefix(e[0], []byte{0x00, 0x2a, 0x9e, 0x9a}):
			psos = append(psos, e)
		}
	}
	if pub == nil || len(psos) != 3 {
		t.Fatalf("recording: pub %x, %d signatures", pub, len(psos))
	}
	for _, e := range psos {
		data := e[0][5 : 5+int(e[0][4])]
		sig := e[1][:len(e[1])-2]
		if !ed25519.Verify(pub, data, sig) {
			t.Fatalf("recorded signature over %d bytes doesn't verify as PureEd25519", len(data))
		}
	}
	r := &replay{t: t, resp: m}
	c, err := Open(r)
	if err != nil {
		t.Fatal(err)
	}
	in := c.Info
	if in.Serial != "23852774" || in.Version != "3.4" || in.ManufacturerName() != "Yubico" || !in.SigIsEd25519() || !in.HasKey() ||
		!in.HasUIF || !in.ExtLc || !in.Chaining || in.MaxCmd != 0x0bfe || in.KDF {
		t.Fatalf("info: %+v", in)
	}
	for _, e := range psos {
		data := e[0][5 : 5+int(e[0][4])]
		sig, err := c.Sign(pub, "123456", data)
		if err != nil || !bytes.Equal(sig, e[1][:len(e[1])-2]) {
			t.Fatalf("sign %d bytes: %v", len(data), err)
		}
	}
	if !strings.HasPrefix(r.sent[len(r.sent)-2], "0020008106313233343536") {
		t.Errorf("VERIFY: %s", r.sent[len(r.sent)-2])
	}
}

// emu is a software OpenPGP card for the parts recordings don't cover: generation, UIF, PIN handling, long inputs.
type emu struct {
	userPIN, adminPIN string
	tries, adminTries int
	generated         int
	verified, admin   bool
	attrs             []byte
	algs              [][]byte // FA list; nil: no FA
	priv              ed25519.PrivateKey
	fpr, gentime      []byte
	pw1               byte
	uif               []byte // nil: no UIF
	ext               bool
	maxCmd            int
	chaining          bool
	noGenerate        bool
	kdf               bool
	chain             []byte
	pending           []byte
	maxSign           int // 0: any length
	wrong6982         bool
	log               []string
}

func newEmu() *emu {
	return &emu{userPIN: "123456", adminPIN: "12345678", tries: 3, adminTries: 3, attrs: []byte{0x01, 0x08, 0x00, 0x00, 0x11, 0x00},
		algs: [][]byte{{0x01, 0x08, 0x00, 0x00, 0x11, 0x00}, Ed25519Attrs}, pw1: 0x01, uif: []byte{0x00, 0x20}, ext: true, maxCmd: 0x0bfe,
		chaining: true, fpr: make([]byte, 20)}
}

func tlvb(tag uint16, v []byte) []byte {
	var b []byte
	if tag > 0xff {
		b = []byte{byte(tag >> 8), byte(tag)}
	} else {
		b = []byte{byte(tag)}
	}
	switch {
	case len(v) < 0x80:
		b = append(b, byte(len(v)))
	case len(v) < 0x100:
		b = append(b, 0x81, byte(len(v)))
	default:
		b = append(b, 0x82, byte(len(v)>>8), byte(len(v)))
	}
	return append(b, v...)
}

func (e *emu) appData() []byte {
	caps := byte(0)
	if e.chaining {
		caps |= 0x80
	}
	if e.ext {
		caps |= 0x40
	}
	aid := []byte{0xd2, 0x76, 0x00, 0x01, 0x24, 0x01, 0x03, 0x04, 0xf1, 0xd0, 0x12, 0x34, 0x56, 0x78, 0, 0}
	disc := tlvb(0xc1, e.attrs)
	disc = append(disc, tlvb(0xc4, []byte{e.pw1, 0x7f, 0x7f, 0x7f, byte(e.tries), 0x00, byte(e.adminTries)})...)
	disc = append(disc, tlvb(0xc5, append(append([]byte{}, e.fpr...), make([]byte, 40)...))...)
	if e.uif != nil {
		disc = append(disc, tlvb(0xd6, e.uif)...)
	}
	if e.ext {
		el := append(tlvb(0x02, []byte{byte(e.maxCmd >> 8), byte(e.maxCmd)}), tlvb(0x02, []byte{0x0b, 0xfe})...)
		disc = append(disc, tlvb(0x7f66, el)...)
	}
	b := tlvb(0x4f, aid)
	b = append(b, tlvb(0x5f52, []byte{0x00, 0x73, 0x00, 0x00, caps})...)
	b = append(b, tlvb(0x73, disc)...)
	return tlvb(0x6e, b)
}

func ok(b []byte) []byte { return append(b, 0x90, 0x00) }
func sw(s uint16) []byte { return []byte{byte(s >> 8), byte(s)} }

func (e *emu) Transmit(a []byte) ([]byte, error) {
	cla, ins, p1, p2 := a[0], a[1], a[2], a[3]
	var data []byte
	switch {
	case len(a) <= 5:
	case a[4] != 0:
		data = a[5 : 5+int(a[4])]
	case len(a) > 7:
		if !e.ext {
			return sw(0x6700), nil
		}
		n := int(binary.BigEndian.Uint16(a[5:7]))
		if n > e.maxCmd {
			return sw(0x6700), nil
		}
		data = a[7 : 7+n]
	}
	e.log = append(e.log, hex.EncodeToString(a[:4]))
	if cla&0x10 != 0 {
		if !e.chaining {
			return sw(0x6884), nil
		}
		e.chain = append(e.chain, data...)
		return sw(0x9000), nil
	}
	if e.chain != nil {
		data = append(e.chain, data...)
		e.chain = nil
	}
	switch ins {
	case 0xa4:
		return sw(0x9000), nil
	case 0xca:
		switch uint16(p1)<<8 | uint16(p2) {
		case 0x6e:
			d := e.appData()
			if len(d) > 256 { // a short Le gets the rest with GET RESPONSE
				rest := d[256:]
				e.pending = rest
				return append(d[:256], 0x61, byte(len(rest))), nil
			}
			return ok(d), nil
		case 0xf9:
			if e.kdf {
				return ok(tlvb(0x81, []byte{0x03})), nil
			}
			return ok(tlvb(0x81, []byte{0x00})), nil
		case 0xc4:
			return ok([]byte{e.pw1, 0x7f, 0x7f, 0x7f, byte(e.tries), 0x00, byte(e.adminTries)}), nil
		case 0xfa:
			if e.algs == nil {
				return sw(0x6a88), nil
			}
			var l []byte
			for _, a := range e.algs {
				l = append(l, tlvb(0xc1, a)...)
			}
			return ok(tlvb(0xfa, l)), nil
		}
		return sw(0x6a88), nil
	case 0xc0:
		r := e.pending
		e.pending = nil
		return ok(r), nil
	case 0x20:
		want, tries := e.userPIN, &e.tries
		if p2 == 0x83 {
			want, tries = e.adminPIN, &e.adminTries
		}
		if *tries == 0 {
			return sw(0x6983), nil
		}
		if string(data) != want {
			*tries--
			if e.wrong6982 {
				return sw(0x6982), nil
			}
			return sw(0x63c0 | uint16(*tries)), nil
		}
		*tries = 3
		if p2 == 0x83 {
			e.admin = true
		} else {
			e.verified = true
		}
		return sw(0x9000), nil
	case 0x24:
		return sw(0x9000), nil
	case 0xda:
		if !e.admin {
			return sw(0x6982), nil
		}
		switch p2 {
		case 0xc1:
			for _, a := range e.algs {
				if bytes.Equal(a, data) {
					e.attrs = append([]byte{}, data...)
					return sw(0x9000), nil
				}
			}
			if e.algs == nil && bytes.Equal(data, Ed25519Attrs) {
				e.attrs = append([]byte{}, data...)
				return sw(0x9000), nil
			}
			return sw(0x6a80), nil
		case 0xc7:
			e.fpr = append([]byte{}, data...)
		case 0xce:
			e.gentime = append([]byte{}, data...)
		case 0xc4:
			e.pw1 = data[0]
		case 0xd6:
			if e.uif == nil {
				return sw(0x6a88), nil
			}
			e.uif = append([]byte{}, data...)
		}
		return sw(0x9000), nil
	case 0x47:
		if p1 == 0x80 {
			if e.noGenerate {
				return sw(0x6d00), nil
			}
			if !e.admin {
				return sw(0x6982), nil
			}
			_, e.priv, _ = ed25519.GenerateKey(rand.Reader)
			e.generated++
		}
		if e.priv == nil {
			return sw(0x6a88), nil
		}
		return ok(tlvb(0x7f49, tlvb(0x86, e.priv.Public().(ed25519.PublicKey)))), nil
	case 0x2a:
		if !e.verified {
			return sw(0x6982), nil
		}
		if e.maxSign > 0 && len(data) > e.maxSign {
			return sw(0x6700), nil
		}
		if e.pw1 == 0x00 {
			e.verified = false
		}
		return ok(ed25519.Sign(e.priv, data)), nil
	}
	return sw(0x6d00), nil
}
func (e *emu) Close() error     { return nil }
func (e *emu) Begin() error     { return nil }
func (e *emu) End() error       { return nil }
func (e *emu) Reconnect() error { return nil }

func TestGenerateAndSign(t *testing.T) {
	e := newEmu()
	c, err := Open(e)
	if err != nil {
		t.Fatal(err)
	}
	c.Now = func() time.Time { return time.Unix(1700000000, 0) }
	if c.Info.HasKey() || c.Info.SigIsEd25519() || c.Info.Serial != "12345678" || c.Info.ManufacturerName() != "CanoKeys" {
		t.Fatalf("info: %+v", c.Info)
	}
	if _, err := c.GenerateEd25519("wrong-admin", false); err == nil {
		t.Fatal("wrong admin PIN accepted")
	} else if n, isPIN := WrongPIN(err); !isPIN || n != 2 {
		t.Fatalf("wrong admin PIN: %v", err)
	}
	r, err := c.GenerateEd25519("12345678", false)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Touch || !r.PINEvery || !bytes.Equal(e.uif, []byte{0x01, 0x20}) || e.pw1 != 0x00 || !bytes.Equal(e.attrs, Ed25519Attrs) {
		t.Fatalf("generate: %+v, card uif %x pw1 %x", r, e.uif, e.pw1)
	}
	if !bytes.Equal(e.fpr, Fingerprint(r.Public, c.Now())) || binary.BigEndian.Uint32(e.gentime) != 1700000000 {
		t.Fatal("fingerprint or generation time not written")
	}
	if !c.Info.HasKey() || !c.Info.SigIsEd25519() {
		t.Fatal("info not refreshed")
	}
	// A second generation without --replace-key is refused.
	if _, err := c.GenerateEd25519("12345678", false); !errors.Is(err, ErrKeyPresent) {
		t.Fatalf("second generate: %v", err)
	}
	touched := 0
	s, err := NewSigner(c, func() (string, error) { return "123456", nil }, func() { touched++ })
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(s.Public().(ed25519.PublicKey), r.Public) || s.KeyID() == "" || s.Alg() != "ed25519" {
		t.Fatal("signer key")
	}
	// Inputs of every size class: short APDU, extended Lc, and the card's maximum.
	for _, n := range []int{100, 255, 256, 0x0bfe, 3110} { // 3110: over the maximum command length, chained
		msg := bytes.Repeat([]byte{byte(n)}, n)
		sig, err := s.Sign(msg)
		if err != nil || !ed25519.Verify(r.Public, msg, sig) {
			t.Fatalf("sign %d bytes: %v", n, err)
		}
	}
	if touched != 5 {
		t.Errorf("touch notices: %d", touched)
	}
	// Longer than the card's buffer: the card's refusal is reported with the size.
	e.maxSign = 4096
	if _, err := s.Sign(make([]byte, 5000)); err == nil || !strings.Contains(err.Error(), "5000-byte signing input") {
		t.Fatalf("too long: %v", err)
	}
	// Wrong PIN: the tries left.
	s.pin = func() (string, error) { return "000000", nil }
	if _, err := s.Sign([]byte("x")); err == nil {
		t.Fatal("wrong PIN signed")
	} else if n, isPIN := WrongPIN(err); !isPIN || n != 2 {
		t.Fatalf("wrong PIN: %v", err)
	}
}

// Without extended length, a long input goes by command chaining.
func TestChaining(t *testing.T) {
	e := newEmu()
	e.ext, e.maxCmd = false, 255
	c, _ := Open(e)
	if _, err := c.GenerateEd25519("12345678", false); err != nil {
		t.Fatal(err)
	}
	pub, err := c.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	msg := bytes.Repeat([]byte("mmp"), 400)
	sig, err := c.Sign(pub, "123456", msg)
	if err != nil || !ed25519.Verify(pub, msg, sig) {
		t.Fatalf("chained sign: %v", err)
	}
	chained := 0
	for _, l := range e.log {
		if strings.HasPrefix(l, "102a") {
			chained++
		}
	}
	if chained != 4 {
		t.Fatalf("%d chained PSO commands (want 4 for 1200 bytes)", chained)
	}
	// Neither extended length nor chaining: refused with the sizes.
	e.chaining = false
	c, _ = Open(e)
	if _, err := c.Sign(pub, "123456", msg); err == nil || !strings.Contains(err.Error(), "at most 255") {
		t.Fatalf("no chaining: %v", err)
	}
}

// Cards that can't do what mmp-sign needs are refused clearly: no Ed25519, no on-card generation, KDF PINs. A card
// without UIF gets the key, with a clear note that it has no touch.
func TestRefusals(t *testing.T) {
	e := newEmu()
	e.algs = [][]byte{{0x01, 0x08, 0x00, 0x00, 0x11, 0x00}}
	c, _ := Open(e)
	if _, err := c.GenerateEd25519("12345678", false); err == nil || !strings.Contains(err.Error(), "doesn't offer Ed25519") {
		t.Fatalf("no Ed25519: %v", err)
	}
	e = newEmu()
	e.noGenerate = true
	c, _ = Open(e)
	if _, err := c.GenerateEd25519("12345678", false); err == nil || !strings.Contains(err.Error(), "never imports") {
		t.Fatalf("no generation: %v", err)
	}
	e = newEmu()
	e.kdf = true
	c, _ = Open(e)
	if _, err := c.GenerateEd25519("12345678", false); err == nil || !strings.Contains(err.Error(), "KDF") {
		t.Fatalf("KDF: %v", err)
	}
	e = newEmu()
	e.uif = nil
	e.algs = nil // no algorithm list: PUT DATA C1 decides
	c, _ = Open(e)
	r, err := c.GenerateEd25519("12345678", false)
	if err != nil || r.Touch || !strings.Contains(r.TouchNote, "no user interaction flag") {
		t.Fatalf("no UIF: %+v %v", r, err)
	}
}

func TestParseTLV(t *testing.T) {
	if _, err := parseTLV([]byte{0x6e, 0x82, 0x01}); err == nil {
		t.Error("truncated length accepted")
	}
	if _, err := parseTLV([]byte{0x4f, 0x05, 0x01}); err == nil {
		t.Error("overlong value accepted")
	}
	if ch, ext := cardCaps([]byte{0x00, 0x73, 0x00, 0x00, 0xc0}); !ch || !ext {
		t.Error("card capabilities")
	}
	if b := encode(0, 0x2a, 0x9e, 0x9a, make([]byte, 300), true, true); len(b) != 4+3+300+2 || b[4] != 0 || b[5] != 0x01 || b[6] != 0x2c {
		t.Errorf("extended APDU %x", b[:7])
	}
}

// resetReader is an emulated PC/SC reader (N361): like Windows, it resets the card when a transaction sits idle for
// more than 5 s, and it can reset the card right after a chosen command ran (the answer is lost). A reset clears the
// card's PIN state; commands fail with ErrCardReset until Reconnect.
type resetReader struct {
	e         *emu
	now       time.Time
	last      time.Time
	inTx      bool
	broken    bool
	resetAt   string // hex prefix of a command after which the card resets (once)
	resets    int
	reconnect int
}

func (r *resetReader) reset() {
	r.broken = true
	r.resets++
	r.e.verified, r.e.admin, r.e.chain = false, false, nil
}

func (r *resetReader) Begin() error {
	if r.broken {
		return ErrCardReset
	}
	r.inTx, r.last = true, r.now
	return nil
}

func (r *resetReader) End() error { r.inTx = false; return nil }

func (r *resetReader) Reconnect() error { r.broken = false; r.reconnect++; return nil }

func (r *resetReader) Close() error { return nil }

func (r *resetReader) Transmit(a []byte) ([]byte, error) {
	if r.inTx && r.now.Sub(r.last) > 5*time.Second {
		r.reset()
	}
	if r.broken {
		return nil, fmt.Errorf("scard: %w", ErrCardReset)
	}
	resp, err := r.e.Transmit(a)
	r.last = r.now
	if r.resetAt != "" && strings.HasPrefix(hex.EncodeToString(a), r.resetAt) {
		r.resetAt = ""
		r.reset()
		return nil, fmt.Errorf("scard: %w", ErrCardReset)
	}
	return resp, err
}

// A person who takes 30 s to type each PIN doesn't get the card reset: no transaction is held while prompting.
func TestSlowPINNoReset(t *testing.T) {
	r := &resetReader{e: newEmu(), now: time.Unix(1700000000, 0)}
	c, err := Open(r)
	if err != nil {
		t.Fatal(err)
	}
	r.now = r.now.Add(30 * time.Second) // typing the admin PIN
	g, err := c.GenerateEd25519("12345678", false)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSigner(c, func() (string, error) { r.now = r.now.Add(30 * time.Second); return "123456", nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sign([]byte("slow")); err != nil || r.resets != 0 {
		t.Fatalf("sign after a slow PIN: %v, %d resets", err, r.resets)
	}
	_ = g
	// The old way (one transaction for the card's life, PIN typed inside it) is what the reader resets.
	r.Begin()
	r.now = r.now.Add(6 * time.Second)
	if _, err := r.Transmit([]byte{0x00, 0xca, 0x00, 0x6e, 0x00}); !errors.Is(err, ErrCardReset) {
		t.Fatalf("idle transaction not reset: %v", err)
	}
	r.End()
	r.Reconnect()
}

// A reset under a command: the step is repeated once after reconnecting, but GENERATE isn't repeated when the first
// one made a key, and a VERIFY whose retry counter went down isn't sent again.
func TestResetRecovery(t *testing.T) {
	// Reset right after GENERATE ran: the new key is used, not a second one.
	r := &resetReader{e: newEmu(), now: time.Unix(1700000000, 0), resetAt: "00478000"}
	c, err := Open(r)
	if err != nil {
		t.Fatal(err)
	}
	g, err := c.GenerateEd25519("12345678", false)
	if err != nil {
		t.Fatal(err)
	}
	if r.e.generated != 1 || r.resets != 1 || r.reconnect != 1 || !g.Public.Equal(r.e.priv.Public()) || !bytes.Equal(r.e.fpr, g.Fingerprint) {
		t.Fatalf("generate across a reset: generated %d, resets %d, reconnects %d", r.e.generated, r.resets, r.reconnect)
	}
	// Reset during PSO: VERIFY and PSO again, one signature out.
	r.resetAt = "002a9e9a"
	sig, err := c.Sign(g.Public, "123456", []byte("after reset"))
	if err != nil || !ed25519.Verify(g.Public, []byte("after reset"), sig) || r.resets != 2 {
		t.Fatalf("sign across a reset: %v (resets %d)", err, r.resets)
	}
	// Reset right after a wrong VERIFY counted: not sent again; reported as a wrong PIN with the tries left.
	r.resetAt = "00200081"
	_, err = c.Sign(g.Public, "000000", []byte("x"))
	if n, isPIN := WrongPIN(err); !isPIN || n != 2 || r.e.tries != 2 {
		t.Fatalf("wrong PIN across a reset: %v, card tries %d", err, r.e.tries)
	}
	// Reset right after a right VERIFY: the counter didn't go down, VERIFY again, then sign.
	r.resetAt = "00200081"
	if _, err := c.Sign(g.Public, "123456", []byte("y")); err != nil || r.e.tries != 3 {
		t.Fatalf("right PIN across a reset: %v, card tries %d", err, r.e.tries)
	}
	// A reset during a PIN change isn't repeated.
	r.resetAt = "00240081"
	if err := c.ChangePIN(false, "123456", "654321"); err == nil || !strings.Contains(err.Error(), "isn't known whether the PIN changed") {
		t.Fatalf("PIN change across a reset: %v", err)
	}
	// Reset right after a GENERATE that replaced an existing key: the new key (not the old one) is used.
	r.resetAt = "00478000"
	old := g.Public
	g2, err := c.GenerateEd25519("12345678", true)
	if err != nil || g2.Public.Equal(old) || r.e.generated != 2 {
		t.Fatalf("replace across a reset: %v, generated %d", err, r.e.generated)
	}
}

// N363: a SmartPGP card answers a wrong PIN with 6982; mmp-sign reads the counter and reports a wrong PIN.
func TestWrongPIN6982(t *testing.T) {
	e := newEmu()
	e.wrong6982 = true
	c, _ := Open(e)
	_, err := c.GenerateEd25519("wrong-admin", false)
	if n, isPIN := WrongPIN(err); !isPIN || n != 2 || !strings.Contains(err.Error(), "6982") {
		t.Fatalf("admin: %v", err)
	}
	if _, err := c.GenerateEd25519("12345678", false); err != nil {
		t.Fatal(err)
	}
	pub, _ := c.PublicKey()
	if _, err := c.Sign(pub, "000000", []byte("x")); err == nil {
		t.Fatal("wrong PIN signed")
	} else if n, isPIN := WrongPIN(err); !isPIN || n != 2 {
		t.Fatalf("user: %v", err)
	}
}
