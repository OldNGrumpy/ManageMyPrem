// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package yubikey

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/signer"
)

// fake is a YubiKey PIV application in memory: generated keys with PIN always and touch always, an optional
// imported key, a PIN and a management key.
type fake struct {
	ver      [3]int
	mk, pin  string
	slots    map[byte]*fslot
	pinAsked int
	signed   int
}

type fslot struct {
	priv ed25519.PrivateKey
	info KeyInfo
}

func newFake(ver [3]int) *fake {
	return &fake{ver: ver, mk: "mk", pin: "12345678", slots: map[byte]*fslot{}}
}

func (f *fake) Serial() (uint32, error) { return 31415926, nil }
func (f *fake) Version() [3]int         { return f.ver }
func (f *fake) KeyInfo(slot byte) (KeyInfo, error) {
	s := f.slots[slot]
	if s == nil {
		return KeyInfo{}, ErrEmptySlot
	}
	return s.info, nil
}
func (f *fake) Generate(mk []byte, slot byte) (ed25519.PublicKey, error) {
	if string(mk) != f.mk {
		return nil, errors.New("authenticating with management key: wrong key")
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	f.slots[slot] = &fslot{priv, KeyInfo{Algorithm: "ed25519", PINAlways: true, TouchAlways: true, Generated: true, Public: pub}}
	return pub, nil
}
func (f *fake) ManagementKeyFromPIN(string) ([]byte, error) { return nil, nil }
func (f *fake) Attest(slot byte) (*Attestation, error) {
	return nil, errors.New("no attestation in the fake")
}
func (f *fake) Sign(slot byte, pub ed25519.PublicKey, pin func() (string, error), msg []byte) ([]byte, error) {
	s := f.slots[slot]
	if s == nil || !s.info.Public.(ed25519.PublicKey).Equal(pub) {
		return nil, errors.New("no such key")
	}
	p, err := pin()
	f.pinAsked++
	if err != nil || p != f.pin {
		return nil, errors.New("verify PIN: wrong PIN")
	}
	f.signed++
	return ed25519.Sign(s.priv, msg), nil
}
func (f *fake) Close() error { return nil }

func TestFirmware(t *testing.T) {
	for _, c := range []struct {
		v  [3]int
		ok bool
	}{{[3]int{5, 7, 0}, true}, {[3]int{5, 7, 2}, true}, {[3]int{5, 8, 0}, true}, {[3]int{6, 0, 0}, true},
		{[3]int{5, 6, 9}, false}, {[3]int{5, 4, 3}, false}, {[3]int{4, 3, 7}, false}} {
		err := CheckFirmware(newFake(c.v))
		if (err == nil) != c.ok {
			t.Errorf("firmware %v: %v", c.v, err)
		}
		if err != nil && !strings.Contains(err.Error(), "5.7 or later") {
			t.Errorf("message: %v", err)
		}
	}
	if _, err := Generate(newFake([3]int{5, 4, 3}), 0x9c, []byte("mk"), false); err == nil {
		t.Error("generated on firmware 5.4")
	}
	if _, err := NewSigner(newFake([3]int{5, 4, 3}), 0x9c, nil, nil); err == nil {
		t.Error("signer on firmware 5.4")
	}
}

func TestSlots(t *testing.T) {
	for _, s := range []string{"9c", "9C", "0x9a", "9d", "9e", "82", "95"} {
		if _, err := ParseSlot(s); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	for _, s := range []string{"9b", "80", "81", "96", "f9", "", "zz"} {
		if _, err := ParseSlot(s); err == nil {
			t.Errorf("%s accepted", s)
		}
	}
}

// Generate makes the key on the card, refuses to overwrite, and the signer signs envelopes that verify, asking for
// the PIN at every signature.
func TestGenerateSign(t *testing.T) {
	f := newFake([3]int{5, 7, 1})
	if _, err := Generate(f, 0x9c, []byte("wrong"), false); err == nil {
		t.Fatal("wrong management key accepted")
	}
	g, err := Generate(f, 0x9c, []byte("mk"), false)
	if err != nil {
		t.Fatal(err)
	}
	if g.KeyID != ids.Ed25519KeyID(g.Public) || g.Serial != 31415926 {
		t.Fatalf("generated %+v", g)
	}
	if _, err := Generate(f, 0x9c, []byte("mk"), false); err == nil || !strings.Contains(err.Error(), "--replace-slot") {
		t.Fatalf("overwrote the slot: %v", err)
	}
	touched := 0
	s, err := NewSigner(f, 0x9c, func() (string, error) { return "12345678", nil }, func() { touched++ })
	if err != nil {
		t.Fatal(err)
	}
	if s.KeyID() != g.KeyID || s.Alg() != "ed25519" {
		t.Fatalf("signer %s %s", s.KeyID(), s.Alg())
	}
	for i := range 2 {
		env, _ := envelope.New("POLICY", 1, "01a20000-0000-7000-8000-000000000001", map[string]any{"n": i})
		if err := signer.SignEnvelope(env, s); err != nil {
			t.Fatal(err)
		}
		raw, _ := env.JSON()
		o, _, err := envelope.Open(raw, "01a20000-0000-7000-8000-000000000001")
		if err != nil {
			t.Fatal(err)
		}
		if len(o.ValidKeys(map[string]envelope.Key{g.KeyID: {ID: g.KeyID, Alg: "ed25519", Ed: g.Public}})) != 1 {
			t.Fatal("YubiKey signature doesn't verify")
		}
	}
	if f.pinAsked != 2 || f.signed != 2 || touched != 2 {
		t.Errorf("PIN asked %d, signed %d, touch prompts %d: want 2 each (PIN and touch always)", f.pinAsked, f.signed, touched)
	}
	bad, _ := NewSigner(f, 0x9c, func() (string, error) { return "000000", nil }, nil)
	if _, err := bad.Sign([]byte("x")); err == nil {
		t.Error("wrong PIN signed")
	}
	if _, err := NewSigner(f, 0x9d, nil, nil); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Errorf("empty slot: %v", err)
	}
	g2, err := Generate(f, 0x9c, []byte("mk"), true)
	if err != nil || bytes.Equal(g2.Public, g.Public) {
		t.Errorf("replace: %v", err)
	}
}

// Keys that don't meet the policy are refused for signing: imported, PIN or touch not always, not Ed25519.
func TestPolicyRefused(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	ok := KeyInfo{Algorithm: "ed25519", PINAlways: true, TouchAlways: true, Generated: true, Public: pub}
	if err := CheckPolicy(ok); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*KeyInfo){
		"imported":   func(k *KeyInfo) { k.Generated = false },
		"pin once":   func(k *KeyInfo) { k.PINAlways = false },
		"touch none": func(k *KeyInfo) { k.TouchAlways = false },
		"ecdsa":      func(k *KeyInfo) { k.Algorithm = "ecdsa-p256" },
	} {
		k := ok
		mod(&k)
		f := newFake([3]int{5, 7, 0})
		f.slots[0x9c] = &fslot{priv, k}
		if _, err := NewSigner(f, 0x9c, nil, nil); err == nil {
			t.Errorf("%s: signer accepted", name)
		}
	}
}

// N361: with Reopen, the PIN is asked for while the YubiKey is closed (piv-go holds a PC/SC transaction while it is
// open, and Windows resets a card whose transaction idles while a person types); each signature opens and closes it.
func TestSignerReopen(t *testing.T) {
	f := newFake([3]int{5, 7, 1})
	g, err := Generate(f, 0x9c, []byte("mk"), false)
	if err != nil {
		t.Fatal(err)
	}
	open, asked, askedWhileOpen := false, 0, false
	s, err := NewSigner(f, 0x9c, func() (string, error) {
		asked++
		askedWhileOpen = askedWhileOpen || open
		return "12345678", nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	opens := 0
	s.Reopen = func() (Card, error) { open = true; opens++; return &closeTracker{f, &open}, nil }
	for i := range 2 {
		msg := []byte{byte(i)}
		sig, err := s.Sign(msg)
		if err != nil || !ed25519.Verify(g.Public, msg, sig) {
			t.Fatalf("sign %d: %v", i, err)
		}
	}
	if asked != 2 || opens != 2 || askedWhileOpen || open {
		t.Fatalf("asked %d, opens %d, asked while open %v, left open %v", asked, opens, askedWhileOpen, open)
	}
}

type closeTracker struct {
	*fake
	open *bool
}

func (c *closeTracker) Close() error { *c.open = false; return nil }
