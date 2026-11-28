// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package openpgpcard is mmp-sign's OpenPGP card backend (N359): an Ed25519 signature key generated on an OpenPGP
// card (Functional Specification of the OpenPGP application, v3.4.1), e.g. a Token2 PIN+ (SmartPGP applet) or a
// YubiKey's OpenPGP application (Ed25519 since firmware 5.2.3). It speaks the few APDUs mmp-sign needs over a
// Transport (PC/SC in pcsc.go): SELECT, GET DATA, VERIFY, CHANGE REFERENCE DATA, PUT DATA, GENERATE ASYMMETRIC KEY
// PAIR and PSO: COMPUTE DIGITAL SIGNATURE.
//
// The card's EdDSA signature is PureEdDSA over the data sent (checked against recorded YubiKey exchanges in the
// tests), so mmp-sign sends the whole signing input (LLD Common 4.2), as the key file and PIV backends sign it, and
// the result is a standard Ed25519 signature. Up to the card's maximum command length (7F66) the input goes in one
// extended APDU; beyond it, or without extended length, by command chaining. A card must hold the whole input to
// sign it (EdDSA hashes it twice); one that can't answers with an error, which mmp-sign reports with the size.
//
// Keys are only ever generated on the card; there is no import.
package openpgpcard

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/sha1" //nolint:gosec // the OpenPGP v4 fingerprint (RFC 4880 12.2), written to the card for other tools
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"mmp/common/ids"
)

// AID is the OpenPGP application's AID prefix (RID D2 76 00 01 24, PIX 01).
var AID = []byte{0xd2, 0x76, 0x00, 0x01, 0x24, 0x01}

// Ed25519Attrs are the algorithm attributes of an EdDSA key on curve Ed25519 (algorithm 22, OID 1.3.6.1.4.1.11591.15.1).
var Ed25519Attrs = []byte{0x16, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01}

// Transport sends one command APDU and returns the response including SW1 SW2. Begin and End bracket one short
// exchange in a PC/SC transaction; Reconnect follows a reset or a removed card. A transport reports a card reset or
// removal as an error wrapping ErrCardReset.
//
// N361: no transaction is held while a person types a PIN or waits: Windows resets a card whose transaction sits
// idle for a few seconds (SCARD_W_RESET_CARD), which also clears its PIN state. Every Card method is one short
// transaction; the PIN is an argument, asked for before.
type Transport interface {
	Transmit(apdu []byte) ([]byte, error)
	Begin() error
	End() error
	Reconnect() error
	Close() error
}

// ErrCardReset is a card reset or removed under a command (SCARD_W_RESET_CARD, SCARD_W_REMOVED_CARD).
var ErrCardReset = errors.New("the card was reset")

// SWError is a card's status word other than 9000.
type SWError struct {
	Cmd string
	SW  uint16
}

func (e *SWError) Error() string {
	msg := ""
	switch {
	case e.SW&0xfff0 == 0x63c0:
		msg = fmt.Sprintf("wrong PIN, %d tries left", e.SW&0x0f)
	case e.SW == 0x6982:
		msg = "security status not satisfied (PIN not verified, or touch not given in time)"
	case e.SW == 0x6983:
		msg = "PIN blocked (unblock with the reset code or the admin PIN)"
	case e.SW == 0x6985:
		msg = "conditions of use not satisfied (touch not given in time?)"
	case e.SW == 0x6700:
		msg = "wrong length (the card doesn't take data this long)"
	case e.SW == 0x6a80:
		msg = "incorrect data"
	case e.SW == 0x6a88:
		msg = "data object not found"
	case e.SW == 0x6d00:
		msg = "instruction not supported"
	case e.SW == 0x6b00:
		msg = "wrong parameters"
	}
	if msg != "" {
		return fmt.Sprintf("openpgp card: %s: SW %04X: %s", e.Cmd, e.SW, msg)
	}
	return fmt.Sprintf("openpgp card: %s: SW %04X", e.Cmd, e.SW)
}

// WrongPIN reports a wrong PIN and the tries left.
func WrongPIN(err error) (int, bool) {
	var se *SWError
	if errors.As(err, &se) && se.SW&0xfff0 == 0x63c0 {
		return int(se.SW & 0x0f), true
	}
	return 0, false
}

// Info is what mmp-sign needs from the application related data (6E) and the historical bytes.
type Info struct {
	AID          []byte
	Version      string // application version, e.g. "3.4"
	Manufacturer uint16
	Serial       string // 8 hex digits, as the card and GnuPG print it
	SigAttrs     []byte // C1
	SigFPR       []byte // first 20 bytes of C5
	PW1Status    []byte // C4: byte 0 is 00 when the PIN is needed for every signature
	HasUIF       bool   // D6 present: the card has a user interaction flag (touch) for the signature key
	UIF          []byte // D6 value
	ExtLc        bool   // extended Lc/Le
	Chaining     bool   // command chaining
	MaxCmd       int    // maximum command data length (7F66, or 255)
	KDF          bool   // the PIN is hashed with a KDF before VERIFY (KDF-DO F9): not supported here
}

// HasKey reports whether the signature key slot holds a key (a non-zero fingerprint).
func (i *Info) HasKey() bool { return len(i.SigFPR) == 20 && !bytes.Equal(i.SigFPR, make([]byte, 20)) }

// SigIsEd25519 reports whether the signature key's algorithm attributes are Ed25519.
func (i *Info) SigIsEd25519() bool {
	return len(i.SigAttrs) >= len(Ed25519Attrs) && bytes.Equal(i.SigAttrs[:len(Ed25519Attrs)], Ed25519Attrs)
}

// ManufacturerName names the card maker (the registered IDs mmp-sign is likely to meet).
func (i *Info) ManufacturerName() string {
	switch i.Manufacturer {
	case 0x0006:
		return "Yubico"
	case 0xf1d0:
		return "CanoKeys"
	case 0x000f:
		return "Nitrokey"
	case 0xf517:
		return "FSIJ"
	case 0x0005:
		return "ZeitControl"
	case 0x2c97:
		return "Ledger"
	}
	return fmt.Sprintf("manufacturer %04X", i.Manufacturer)
}

// Card is one OpenPGP card application, selected.
type Card struct {
	t    Transport
	Info *Info
	// Now is the clock for the key generation time (tests).
	Now func() time.Time
}

// Open selects the OpenPGP application on t and reads its data.
func Open(t Transport) (*Card, error) {
	c := &Card{t: t, Now: time.Now}
	if err := c.op(func(int) error { return nil }); err != nil {
		return nil, err
	}
	return c, nil
}

// op runs f in one transaction after SELECT and reading the card's data. If the card is reset or removed under it,
// op reconnects and runs f once more (attempt 1), again after SELECT and a fresh read: f decides what may be
// repeated (N361).
func (c *Card) op(f func(attempt int) error) error {
	err := c.once(f, 0)
	if !errors.Is(err, ErrCardReset) {
		return err
	}
	if rerr := c.t.Reconnect(); rerr != nil {
		return fmt.Errorf("openpgp card: reconnect after a reset: %w (first: %v)", rerr, err)
	}
	return c.once(f, 1)
}

func (c *Card) once(f func(int) error, attempt int) error {
	if err := c.t.Begin(); err != nil {
		return fmt.Errorf("openpgp card: begin transaction: %w", err)
	}
	defer c.t.End()
	if _, err := c.cmd("SELECT", 0x00, 0xa4, 0x04, 0x00, AID, false); err != nil {
		return err
	}
	if err := c.readInfo(); err != nil {
		return err
	}
	return f(attempt)
}

// retries is the retry counter of PW1 (user) or PW3 (admin) from the PW1 status (C4 bytes 5 and 7); -1 if unknown.
func (i *Info) retries(admin bool) int {
	n := 4
	if admin {
		n = 6
	}
	if len(i.PW1Status) <= n {
		return -1
	}
	return int(i.PW1Status[n])
}

// verifyAgain is VERIFY in a repeated attempt after a reset (N361): if the retry counter went down since before
// (the first VERIFY was counted as wrong, its answer lost), it isn't sent again: that is a wrong PIN.
func (c *Card) verifyAgain(admin bool, pin string, before, attempt int) error {
	if attempt > 0 && before >= 0 {
		if now := c.Info.retries(admin); now >= 0 && now < before {
			return &SWError{Cmd: "VERIFY (answer lost in a card reset)", SW: 0x63c0 | uint16(now&0x0f)}
		}
	}
	return c.verifyPIN(admin, pin)
}

// Close closes the transport.
func (c *Card) Close() error { return c.t.Close() }

func (c *Card) readInfo() error {
	d, err := c.getData(0x006e)
	if err != nil {
		return err
	}
	tl, err := parseTLV(d)
	if err != nil {
		return fmt.Errorf("openpgp card: application related data: %w", err)
	}
	in := &Info{MaxCmd: 255}
	if v := find(tl, 0x4f); len(v) >= 14 {
		in.AID = v
		in.Version = fmt.Sprintf("%d.%d", v[6], v[7])
		in.Manufacturer = binary.BigEndian.Uint16(v[8:10])
		in.Serial = strings.ToUpper(hex.EncodeToString(v[10:14]))
	} else {
		return errors.New("openpgp card: no AID in the application related data")
	}
	if h := find(tl, 0x5f52); len(h) > 1 {
		in.Chaining, in.ExtLc = cardCaps(h)
	}
	in.SigAttrs = find(tl, 0xc1)
	if f := find(tl, 0xc5); len(f) >= 20 {
		in.SigFPR = f[:20]
	}
	in.PW1Status = find(tl, 0xc4)
	if u, ok := findOK(tl, 0xd6); ok {
		in.HasUIF, in.UIF = true, u
	}
	if el := find(tl, 0x7f66); len(el) > 0 { // extended length information: 02 02 <max cmd> 02 02 <max resp>
		if inner, err := parseTLV(el); err == nil {
			var ints [][]byte
			for _, e := range inner {
				if e.tag == 0x02 {
					ints = append(ints, e.val)
				}
			}
			if len(ints) >= 1 && len(ints[0]) == 2 {
				in.MaxCmd = int(binary.BigEndian.Uint16(ints[0]))
				in.ExtLc = true
			}
		}
	}
	// KDF-DO (F9, v3.3+): absent on older cards (an error answer is fine).
	if kdf, err := c.getData(0x00f9); err == nil {
		if t, err := parseTLV(kdf); err == nil {
			if v := find(t, 0x81); len(v) == 1 && v[0] == 0x03 {
				in.KDF = true
			}
		}
	}
	c.Info = in
	return nil
}

// cardCaps reads the card capabilities (compact-TLV tag 7, length 3) from the historical bytes: byte 3 bit 8
// command chaining, bit 7 extended Lc and Le.
func cardCaps(h []byte) (chaining, ext bool) {
	for i := 1; i < len(h); {
		tag, l := h[i]>>4, int(h[i]&0x0f)
		if i+1+l > len(h) {
			return
		}
		if tag == 7 && l == 3 {
			b := h[i+3]
			return b&0x80 != 0, b&0x40 != 0
		}
		i += 1 + l
	}
	return
}

// SupportsEd25519 reports whether the card lists Ed25519 for the signature key (algorithm information FA, v3.4).
// known is false when the card doesn't list its algorithms; then only PUT DATA C1 can tell.
func (c *Card) SupportsEd25519() (ok, known bool) {
	c.op(func(int) error { ok, known = c.supportsEd25519(); return nil })
	return ok, known
}

func (c *Card) supportsEd25519() (ok, known bool) {
	if c.Info.SigIsEd25519() {
		return true, true
	}
	d, err := c.getData(0x00fa)
	if err != nil || len(d) == 0 {
		return false, false
	}
	t, err := parseTLV(d)
	if err != nil {
		return false, false
	}
	list := t
	if len(t) == 1 && t[0].tag == 0xfa {
		if list, err = parseTLV(t[0].val); err != nil {
			return false, false
		}
	}
	for _, e := range list {
		if e.tag == 0xc1 && len(e.val) >= len(Ed25519Attrs) && bytes.Equal(e.val[:len(Ed25519Attrs)], Ed25519Attrs) {
			return true, true
		}
	}
	return false, true
}

// verifyPIN verifies PW1 for signing (81) or PW3, the admin PIN (83), inside an op.
func (c *Card) verifyPIN(admin bool, pin string) error {
	if c.Info.KDF {
		return errors.New("openpgp card: the card hashes PINs with a KDF (KDF-DO); mmp-sign doesn't support that: turn the KDF off or use another card")
	}
	ref := byte(0x81)
	name := "VERIFY PIN"
	if admin {
		ref, name = 0x83, "VERIFY admin PIN"
	}
	_, err := c.cmd(name, 0x00, 0x20, 0x00, ref, []byte(pin), false)
	var se *SWError
	if errors.As(err, &se) && se.SW == 0x6982 {
		// N363: some cards (SmartPGP, e.g. Token2 PIN+) answer a wrong PIN with 6982 instead of 63Cx: read the
		// retry counter and report it as a wrong PIN.
		if c4, gerr := c.getData(0x00c4); gerr == nil {
			n := 4
			if admin {
				n = 6
			}
			if len(c4) > n {
				return &SWError{Cmd: name + " (this card answers a wrong PIN with 6982)", SW: 0x63c0 | uint16(c4[n]&0x0f)}
			}
		}
		return fmt.Errorf("openpgp card: %s: wrong PIN (this card answers 6982; the tries left are unknown, check card status --openpgp): %w", name, err)
	}
	return err
}

// ChangePIN changes PW1 (user PIN, at least 6 characters) or PW3 (admin PIN, at least 8).
func (c *Card) ChangePIN(admin bool, old, new string) error {
	min, ref, name := 6, byte(0x81), "CHANGE PIN"
	if admin {
		min, ref, name = 8, 0x83, "CHANGE admin PIN"
	}
	if len(new) < min || len(new) > 127 {
		return fmt.Errorf("openpgp card: the new PIN must have %d to 127 characters", min)
	}
	before := -1
	err := c.op(func(attempt int) error {
		if attempt > 0 { // not repeated: the PIN may have been changed already
			now := c.Info.retries(admin)
			if now >= 0 && before >= 0 && now < before {
				return &SWError{Cmd: name + " (answer lost in a card reset)", SW: 0x63c0 | uint16(now&0x0f)}
			}
			return fmt.Errorf("openpgp card %s: the card was reset during the PIN change, so it isn't known whether the PIN changed; check the retry counters with card status --openpgp, then try the new PIN once (or the old one)", c.Info.Serial)
		}
		before = c.Info.retries(admin)
		_, err := c.cmd(name, 0x00, 0x24, 0x00, ref, append([]byte(old), new...), false)
		return err
	})
	return err
}

// GenerateResult says what key generation set up.
type GenerateResult struct {
	Public      ed25519.PublicKey
	Created     time.Time
	Fingerprint []byte // OpenPGP v4 fingerprint written to the card (C7)
	Touch       bool   // UIF for signing set to on
	TouchNote   string // why touch isn't on
	PINEvery    bool   // the PIN is needed for every signature (C4 byte 0 = 00)
}

// ErrKeyPresent: the signature slot already has a key and replace wasn't asked for.
var ErrKeyPresent = errors.New("openpgp card: the signature key slot already holds a key (a key listed in a POLICY would be lost for good; pass --replace-key to overwrite it)")

// GenerateEd25519 makes an Ed25519 signature key on the card (admin PIN verified first): algorithm attributes,
// GENERATE ASYMMETRIC KEY PAIR, generation time and fingerprint, PIN for every signature, and touch (UIF) for
// signing where the card has it. It refuses a card without Ed25519; it never imports a key.
func (c *Card) GenerateEd25519(adminPIN string, replace bool) (*GenerateResult, error) {
	var r *GenerateResult
	var oldPub ed25519.PublicKey
	before := -1
	err := c.op(func(attempt int) error {
		var err error
		r, err = c.generate(adminPIN, replace, attempt, &oldPub, &before)
		return err
	})
	if err != nil {
		return nil, err
	}
	return r, nil
}

func (c *Card) generate(adminPIN string, replace bool, attempt int, oldPub *ed25519.PublicKey, before *int) (*GenerateResult, error) {
	if attempt == 0 {
		if c.Info.HasKey() && !replace {
			return nil, ErrKeyPresent
		}
		if c.Info.HasKey() && c.Info.SigIsEd25519() {
			*oldPub, _ = c.readPublic()
		}
		*before = c.Info.retries(true)
	}
	ok, known := c.supportsEd25519()
	if known && !ok {
		return nil, fmt.Errorf("openpgp card %s: the card doesn't offer Ed25519 for the signature key (its algorithm list has no EdDSA on curve 25519)", c.Info.Serial)
	}
	if err := c.verifyAgain(true, adminPIN, *before, attempt); err != nil {
		return nil, err
	}
	var pub ed25519.PublicKey
	if attempt > 0 && c.Info.SigIsEd25519() {
		// N361: never GENERATE again blindly: a key the first attempt made (answer lost in the reset) is used.
		if p, err := c.readPublic(); err == nil && (*oldPub == nil || !p.Equal(*oldPub)) {
			pub = p
		}
	}
	if pub == nil {
		if !c.Info.SigIsEd25519() {
			if _, err := c.cmd("PUT DATA algorithm attributes", 0x00, 0xda, 0x00, 0xc1, Ed25519Attrs, false); err != nil {
				return nil, fmt.Errorf("openpgp card %s: the card refused Ed25519 for the signature key: %w", c.Info.Serial, err)
			}
		}
		resp, err := c.cmd("GENERATE ASYMMETRIC KEY PAIR", 0x00, 0x47, 0x80, 0x00, []byte{0xb6, 0x00}, true)
		if err != nil {
			var se *SWError
			if errors.As(err, &se) && (se.SW == 0x6d00 || se.SW == 0x6a81 || se.SW == 0x6b00) {
				return nil, fmt.Errorf("openpgp card %s: the card can't generate the key itself (%w); mmp-sign never imports keys", c.Info.Serial, err)
			}
			return nil, err
		}
		if pub, err = parsePublic(resp); err != nil {
			return nil, err
		}
	}
	r := &GenerateResult{Public: pub, Created: c.Now().UTC().Truncate(time.Second)}
	ts := make([]byte, 4)
	binary.BigEndian.PutUint32(ts, uint32(r.Created.Unix())) //nolint:gosec // until 2106
	r.Fingerprint = Fingerprint(pub, r.Created)
	if _, err := c.cmd("PUT DATA generation time", 0x00, 0xda, 0x00, 0xce, ts, false); err != nil {
		return nil, err
	}
	if _, err := c.cmd("PUT DATA fingerprint", 0x00, 0xda, 0x00, 0xc7, r.Fingerprint, false); err != nil {
		return nil, err
	}
	// The PIN for every signature: PW1 status byte 0 = 00.
	if len(c.Info.PW1Status) == 0 || c.Info.PW1Status[0] != 0x00 {
		if _, err := c.cmd("PUT DATA PW1 status", 0x00, 0xda, 0x00, 0xc4, []byte{0x00}, false); err == nil {
			r.PINEvery = true
		}
	} else {
		r.PINEvery = true
	}
	// Touch for signing: UIF on (01), keeping the card's general feature byte (button).
	if c.Info.HasUIF {
		feat := byte(0x20)
		if len(c.Info.UIF) == 2 {
			feat = c.Info.UIF[1]
		}
		if len(c.Info.UIF) >= 1 && c.Info.UIF[0] == 0x02 { // permanently on: nothing to set
			r.Touch = true
		} else if _, err := c.cmd("PUT DATA UIF", 0x00, 0xda, 0x00, 0xd6, []byte{0x01, feat}, false); err != nil {
			if errors.Is(err, ErrCardReset) {
				return nil, err
			}
			r.TouchNote = "the card refused to turn on touch for signing: " + err.Error()
		} else {
			r.Touch = true
		}
	} else {
		r.TouchNote = "the card has no user interaction flag (touch) for the signature key: each signature needs the PIN only"
	}
	if err := c.readInfo(); err != nil {
		return nil, err
	}
	return r, nil
}

// PublicKey reads the signature key's public key (GENERATE ASYMMETRIC KEY PAIR, read mode).
func (c *Card) PublicKey() (ed25519.PublicKey, error) {
	var pub ed25519.PublicKey
	err := c.op(func(int) error {
		var err error
		pub, err = c.readPublic()
		return err
	})
	return pub, err
}

func (c *Card) readPublic() (ed25519.PublicKey, error) {
	if !c.Info.SigIsEd25519() {
		return nil, fmt.Errorf("openpgp card %s: the signature key isn't Ed25519 (algorithm attributes %X)", c.Info.Serial, c.Info.SigAttrs)
	}
	resp, err := c.cmd("read public key", 0x00, 0x47, 0x81, 0x00, []byte{0xb6, 0x00}, true)
	if err != nil {
		return nil, err
	}
	return parsePublic(resp)
}

// Sign makes the Ed25519 signature over msg with the signature key (PSO: COMPUTE DIGITAL SIGNATURE), after
// VERIFY of pin, and checks it against pub. One transaction; after a reset it is repeated once (a second signature
// does no harm), but a VERIFY whose retry counter went down isn't (N361).
func (c *Card) Sign(pub ed25519.PublicKey, pin string, msg []byte) ([]byte, error) {
	if len(msg) > 255 && !c.Info.Chaining && (!c.Info.ExtLc || len(msg) > c.Info.MaxCmd) {
		max := c.Info.MaxCmd
		if !c.Info.ExtLc {
			max = 255
		}
		return nil, fmt.Errorf("openpgp card %s: the signing input is %d bytes; this card takes at most %d in one command and no command chaining", c.Info.Serial, len(msg), max)
	}
	var sig []byte
	before := -1
	err := c.op(func(attempt int) error {
		if attempt == 0 {
			before = c.Info.retries(false)
		}
		if err := c.verifyAgain(false, pin, before, attempt); err != nil {
			return err
		}
		var err error
		sig, err = c.cmd("PSO: COMPUTE DIGITAL SIGNATURE", 0x00, 0x2a, 0x9e, 0x9a, msg, true)
		if err != nil {
			var se *SWError
			if errors.As(err, &se) && (se.SW == 0x6700 || se.SW == 0x6a80) {
				return fmt.Errorf("openpgp card %s: the card refused a %d-byte signing input (%w)", c.Info.Serial, len(msg), err)
			}
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("openpgp card %s: a %d-byte signature (want 64)", c.Info.Serial, len(sig))
	}
	if !ed25519.Verify(pub, msg, sig) {
		return nil, fmt.Errorf("openpgp card %s: the signature doesn't verify with the card's public key", c.Info.Serial)
	}
	return sig, nil
}

// Fingerprint is the OpenPGP v4 fingerprint of an EdDSA Ed25519 public key created at t (RFC 4880 12.2; the key
// material as in RFC 4880bis: OID, then the MPI of 0x40 || point).
func Fingerprint(pub ed25519.PublicKey, t time.Time) []byte {
	body := []byte{0x04, 0, 0, 0, 0, 22, byte(len(Ed25519Attrs) - 1)}
	binary.BigEndian.PutUint32(body[1:5], uint32(t.Unix())) //nolint:gosec // until 2106
	body = append(body, Ed25519Attrs[1:]...)
	body = append(body, 0x01, 0x07, 0x40) // MPI: 263 bits, 0x40 prefix (native point)
	body = append(body, pub...)
	h := sha1.New() //nolint:gosec // the format's fingerprint
	h.Write([]byte{0x99, byte(len(body) >> 8), byte(len(body))})
	h.Write(body)
	return h.Sum(nil)
}

func parsePublic(resp []byte) (ed25519.PublicKey, error) {
	t, err := parseTLV(resp)
	if err != nil {
		return nil, fmt.Errorf("openpgp card: public key: %w", err)
	}
	p := find(t, 0x86)
	if len(p) == 33 && p[0] == 0x40 {
		p = p[1:]
	}
	if len(p) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("openpgp card: public key of %d bytes (want an Ed25519 point of 32)", len(p))
	}
	return ed25519.PublicKey(append([]byte(nil), p...)), nil
}

// getData is GET DATA for a simple or constructed data object.
func (c *Card) getData(tag uint16) ([]byte, error) {
	return c.cmd("GET DATA "+strconv.FormatUint(uint64(tag), 16), 0x00, 0xca, byte(tag>>8), byte(tag), nil, true)
}

// cmd sends one command (extended Lc/Le when the data is longer than 255 bytes and fits the card's maximum command
// length, else command chaining), follows 61xx with GET RESPONSE and 6Cxx with the right Le, and returns the data or an SWError.
func (c *Card) cmd(name string, cla, ins, p1, p2 byte, data []byte, le bool) ([]byte, error) {
	ext := c.Info != nil && c.Info.ExtLc && len(data) > 255 && len(data) <= c.Info.MaxCmd
	if len(data) > 255 && !ext {
		if c.Info == nil || !c.Info.Chaining {
			return nil, fmt.Errorf("openpgp card: %s: %d bytes of data and the card takes neither extended length nor chaining", name, len(data))
		}
		for len(data) > 255 {
			r, err := c.t.Transmit(encode(cla|0x10, ins, p1, p2, data[:255], false, false))
			if err != nil {
				return nil, err
			}
			if sw := status(r); sw != 0x9000 {
				return nil, &SWError{Cmd: name, SW: sw}
			}
			data = data[255:]
		}
	}
	r, err := c.t.Transmit(encode(cla, ins, p1, p2, data, le, ext))
	if err != nil {
		return nil, fmt.Errorf("openpgp card: %s: %w", name, err)
	}
	if len(r) < 2 {
		return nil, fmt.Errorf("openpgp card: %s: short response", name)
	}
	if r[len(r)-2] == 0x6c { // wrong Le: send again with the length the card wants
		apdu := encode(cla, ins, p1, p2, data, false, false)
		if r, err = c.t.Transmit(append(apdu, r[len(r)-1])); err != nil {
			return nil, err
		}
	}
	var out []byte
	for {
		if len(r) < 2 {
			return nil, fmt.Errorf("openpgp card: %s: short response", name)
		}
		out = append(out, r[:len(r)-2]...)
		sw := status(r)
		if sw>>8 != 0x61 {
			if sw != 0x9000 {
				return nil, &SWError{Cmd: name, SW: sw}
			}
			return out, nil
		}
		if r, err = c.t.Transmit([]byte{0x00, 0xc0, 0x00, 0x00, byte(sw)}); err != nil {
			return nil, err
		}
	}
}

func status(r []byte) uint16 { return binary.BigEndian.Uint16(r[len(r)-2:]) }

// encode builds a command APDU: short (Lc 1 byte, Le 00) or extended (Lc 00 HH LL, Le HH LL = 0000).
func encode(cla, ins, p1, p2 byte, data []byte, le, ext bool) []byte {
	b := []byte{cla, ins, p1, p2}
	switch {
	case ext:
		b = append(b, 0x00, byte(len(data)>>8), byte(len(data)))
		b = append(b, data...)
		if le {
			b = append(b, 0x00, 0x00)
		}
	case len(data) > 0:
		b = append(b, byte(len(data)))
		b = append(b, data...)
		if le {
			b = append(b, 0x00)
		}
	case le:
		b = append(b, 0x00)
	}
	return b
}

// tlv is one BER-TLV element.
type tlv struct {
	tag uint16
	val []byte
	sub []tlv // constructed
}

func parseTLV(b []byte) ([]tlv, error) {
	var out []tlv
	for len(b) > 0 {
		if b[0] == 0x00 || b[0] == 0xff { // padding
			b = b[1:]
			continue
		}
		tag := uint16(b[0])
		constructed := b[0]&0x20 != 0
		i := 1
		if b[0]&0x1f == 0x1f {
			if len(b) < 2 {
				return nil, errors.New("truncated tag")
			}
			tag = tag<<8 | uint16(b[1])
			i = 2
		}
		if i >= len(b) {
			return nil, errors.New("truncated length")
		}
		l := int(b[i])
		i++
		switch {
		case l == 0x81:
			if i >= len(b) {
				return nil, errors.New("truncated length")
			}
			l = int(b[i])
			i++
		case l == 0x82:
			if i+1 >= len(b) {
				return nil, errors.New("truncated length")
			}
			l = int(b[i])<<8 | int(b[i+1])
			i += 2
		case l > 0x82:
			return nil, errors.New("bad length")
		}
		if i+l > len(b) {
			return nil, fmt.Errorf("tag %X: value runs past the end", tag)
		}
		e := tlv{tag: tag, val: b[i : i+l]}
		if constructed {
			if sub, err := parseTLV(e.val); err == nil {
				e.sub = sub
			}
		}
		out = append(out, e)
		b = b[i+l:]
	}
	return out, nil
}

func find(t []tlv, tag uint16) []byte { v, _ := findOK(t, tag); return v }

func findOK(t []tlv, tag uint16) ([]byte, bool) {
	for _, e := range t {
		if e.tag == tag {
			return e.val, true
		}
		if v, ok := findOK(e.sub, tag); ok {
			return v, true
		}
	}
	return nil, false
}

// Signer is a card's Ed25519 signature key as an mmp signer (mmp/common/signer.Signer).
type Signer struct {
	c     *Card
	pub   ed25519.PublicKey
	id    string
	pin   func() (string, error)
	touch func()
}

// NewSigner reads the card's signature key; pin is asked for at every signature, touch (may be nil) is called
// right after the PIN on a card with touch on.
func NewSigner(c *Card, pin func() (string, error), touch func()) (*Signer, error) {
	pub, err := c.PublicKey()
	if err != nil {
		return nil, err
	}
	return &Signer{c: c, pub: pub, id: ids.Ed25519KeyID(pub), pin: pin, touch: touch}, nil
}

func (s *Signer) KeyID() string            { return s.id }
func (s *Signer) Alg() string              { return "ed25519" }
func (s *Signer) Public() crypto.PublicKey { return s.pub }
func (s *Signer) Serial() string           { return s.c.Info.Serial }

// Sign asks for the PIN and signs msg, the full signing input.
func (s *Signer) Sign(msg []byte) ([]byte, error) {
	pin, err := s.pin()
	if err != nil {
		return nil, err
	}
	if s.touch != nil && s.c.Info.HasUIF && len(s.c.Info.UIF) > 0 && s.c.Info.UIF[0] != 0x00 {
		s.touch()
	}
	return s.c.Sign(s.pub, pin, msg)
}
