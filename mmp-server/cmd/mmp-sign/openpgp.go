// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package main

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/server/internal/keyspec"
	"mmp/server/internal/openpgpcard"
)

// opDriver opens OpenPGP cards; a variable for tests.
var opDriver interface {
	Open(serial string) (*openpgpcard.Card, error)
} = openpgpcard.PCSC{}

// opSerial checks a --serial for an OpenPGP card (8 hex digits, or empty).
func opSerial(s string) string {
	if s == "" {
		return ""
	}
	sp, err := keyspec.Parse("openpgp@" + s)
	if err != nil {
		die(err)
	}
	return sp.Serial
}

// ykSerial reads a --serial for a YubiKey PIV (decimal, or empty: the only YubiKey).
func ykSerial(s string) uint32 {
	if s == "" {
		return 0
	}
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		die(fmt.Errorf("--serial %s: a YubiKey serial is a decimal number", s))
	}
	return uint32(v)
}

func opOpen(serial string) *openpgpcard.Card {
	c, err := opDriver.Open(serial)
	if err != nil {
		die(err)
	}
	return c
}

func opDescribe(c *openpgpcard.Card) string {
	return fmt.Sprintf("OpenPGP card %s (%s, application %s)", c.Info.Serial, c.Info.ManufacturerName(), c.Info.Version)
}

// opPINPrompt reads a PIN from the terminal (no echo) and retries a wrong one while tries are left.
func opPINPrompt(what string) string { return secret(what) }

// opGenerate is mmp-sign key generate --openpgp (N359): an Ed25519 key generated in the card's signature slot.
func opGenerate(serial, label, entry string, replace bool) {
	c := opOpen(serial)
	defer c.Close()
	fmt.Println(opDescribe(c))
	if replace && c.Info.HasKey() {
		fmt.Printf("WARNING: --replace-key overwrites the signature key of card %s; a key listed in a POLICY is lost for good.\n", c.Info.Serial)
	}
	admin := opPINPrompt(fmt.Sprintf("admin PIN of OpenPGP card %s", c.Info.Serial))
	fmt.Println("generating an Ed25519 key on the card (this can take a few seconds)")
	r, err := c.GenerateEd25519(admin, replace)
	admin = ""
	if err != nil {
		if n, ok := openpgpcard.WrongPIN(err); ok {
			die(fmt.Errorf("wrong admin PIN: %d tries left (three wrong admin PINs block the card's admin functions)", n))
		}
		die(err)
	}
	if label == "" {
		label = "OpenPGP card " + c.Info.Serial
	}
	id := ids.Ed25519KeyID(r.Public)
	e := ykEntry(id, r.Public, label)
	if entry != "" {
		if err := os.WriteFile(entry, e, 0o644); err != nil {
			die(err)
		}
	}
	touch := "touch for every signature"
	if !r.Touch {
		touch = "NO TOUCH: " + r.TouchNote
	}
	pin := "PIN for every signature"
	if !r.PINEvery {
		pin = "the card keeps the PIN verified between signatures (it refused PW1 status 00)"
	}
	fmt.Printf("card         %s slot signature\nkey ID       %s\npublic key   %s\nfingerprint  %s (OpenPGP v4, created %s)\npolicy       Ed25519 generated on the card by this command (no attestation), %s, %s\n",
		c.Info.Serial, id, envelope.B64.EncodeToString(r.Public), strings.ToUpper(hex.EncodeToString(r.Fingerprint)),
		r.Created.Format("2006-01-02 15:04:05 UTC"), pin, touch)
	fmt.Printf("POLICY entry:\n%s", e)
}

// opShow is mmp-sign key show --openpgp: the signature key's ID and POLICY entry (no PIN).
func opShow(serial, label string) {
	c := opOpen(serial)
	defer c.Close()
	pub, err := c.PublicKey()
	if err != nil {
		die(err)
	}
	if label == "" {
		label = "OpenPGP card " + c.Info.Serial
	}
	id := ids.Ed25519KeyID(pub)
	fmt.Printf("%s\nkey ID       %s\npublic key   %s\ntouch        %s\n", opDescribe(c), id, envelope.B64.EncodeToString(pub), opTouch(c.Info))
	fmt.Printf("POLICY entry:\n%s", ykEntry(id, pub, label))
}

func opTouch(in *openpgpcard.Info) string {
	switch {
	case !in.HasUIF:
		return "not available on this card"
	case len(in.UIF) > 0 && in.UIF[0] == 0x00:
		return "off"
	case len(in.UIF) > 0 && in.UIF[0] == 0x02:
		return "on (permanent)"
	case len(in.UIF) > 0 && in.UIF[0] >= 0x03:
		return "cached (a touch covers several signatures for a while)"
	}
	return "on"
}

// opStatus is mmp-sign card status --openpgp.
func opStatus(serial string) {
	c := opOpen(serial)
	defer c.Close()
	in := c.Info
	key := "none"
	switch {
	case in.HasKey() && in.SigIsEd25519():
		if pub, err := c.PublicKey(); err == nil {
			key = "Ed25519, key ID " + ids.Ed25519KeyID(pub)
		} else {
			key = "Ed25519 (public key unreadable: " + err.Error() + ")"
		}
	case in.HasKey():
		key = fmt.Sprintf("not Ed25519 (algorithm attributes %X): mmp-sign can't use it", in.SigAttrs)
	}
	ed := "yes"
	if ok, known := c.SupportsEd25519(); !ok && known {
		ed = "NO: mmp-sign can't use this card"
	} else if !known {
		ed = "not listed by the card (key generate tries it)"
	}
	pinEvery, retries := "unknown", "unknown"
	if len(in.PW1Status) >= 7 {
		pinEvery = "yes"
		if in.PW1Status[0] != 0x00 {
			pinEvery = "no (key generate sets it)"
		}
		retries = fmt.Sprintf("PIN %d, reset code %d, admin PIN %d", in.PW1Status[4], in.PW1Status[5], in.PW1Status[6])
	}
	lengths := fmt.Sprintf("%d bytes in one command", in.MaxCmd)
	if !in.ExtLc {
		lengths = "255 bytes in one command (no extended length)"
	}
	if in.Chaining {
		lengths += ", command chaining"
	}
	kdf := "off"
	if in.KDF {
		kdf = "ON: mmp-sign can't verify PINs on this card"
	}
	fmt.Printf("%s\nsignature key  %s\nEd25519        %s\ntouch (UIF)    %s\nPIN every sig  %s\nretries left   %s\nKDF            %s\nlengths        %s\n",
		opDescribe(c), key, ed, opTouch(in), pinEvery, retries, kdf, lengths)
}

// opPIN is mmp-sign card pin --openpgp: change the user or the admin PIN.
func opPIN(serial string, admin bool) {
	c := opOpen(serial)
	defer c.Close()
	which := "PIN"
	if admin {
		which = "admin PIN"
	}
	old := opPINPrompt(fmt.Sprintf("current %s of OpenPGP card %s", which, c.Info.Serial))
	n1 := opPINPrompt("new " + which)
	n2 := opPINPrompt("new " + which + " again")
	if n1 != n2 {
		die(errors.New("the new PINs differ: nothing changed"))
	}
	if err := c.ChangePIN(admin, old, n1); err != nil {
		if n, ok := openpgpcard.WrongPIN(err); ok {
			die(fmt.Errorf("wrong current %s: %d tries left", which, n))
		}
		die(err)
	}
	fmt.Printf("%s of OpenPGP card %s changed\n", which, c.Info.Serial)
}

// opSigner opens openpgp[@SERIAL] for mmp-sign sign. The card stays open until the process ends.
func opSigner(serial string) *openpgpcard.Signer {
	c := opOpen(serial)
	s, err := openpgpcard.NewSigner(c, func() (string, error) {
		return opPINPrompt(fmt.Sprintf("PIN of OpenPGP card %s", c.Info.Serial)), nil
	}, func() { fmt.Fprintln(os.Stderr, "touch the card now (it blinks)") })
	if err != nil {
		c.Close()
		die(err)
	}
	fmt.Fprintf(os.Stderr, "%s: key %s, touch %s\n", opDescribe(c), s.KeyID(), opTouch(c.Info))
	return s
}

// testSign is mmp-sign card test-sign (N359): random messages of the given sizes signed with a card key and checked
// with crypto/ed25519 against the card's public key, to see on real hardware that the card makes standard Ed25519
// signatures over the whole input and how long an input it takes. Nothing is journaled or written.
// testInstallation is the installation ID in test-sign's signing inputs (any 36 characters give the same size).
const testInstallation = "00000000-0000-7000-8000-000000000000"

func testSign(spec string, sizes []string) {
	sp, err := keyspec.Parse(spec)
	if err != nil {
		die(err)
	}
	var s interface {
		KeyID() string
		Public() crypto.PublicKey
		Sign([]byte) ([]byte, error)
	}
	switch sp.Kind {
	case "openpgp":
		s = opSigner(sp.Serial)
	case "yubikey":
		s = ykSigner(sp)
	default:
		die(errors.New("card test-sign: a yubikey or openpgp key"))
	}
	if len(sizes) == 0 {
		sizes = []string{"64", "4096"}
	}
	pub := s.Public().(ed25519.PublicKey)
	inst := testInstallation
	failed := false
	for _, z := range sizes {
		n, err := strconv.Atoi(z)
		if err != nil || n < 1 || n > 1<<20 {
			die(fmt.Errorf("--size %s: 1 to 1048576 bytes", z))
		}
		// N362: what a round sends, the digest-form signing input of a POLICY with an n-byte payload, checked
		// through the envelope verifier like an imported object.
		payload := make([]byte, n)
		rand.Read(payload)
		msg := envelope.SigInput("POLICY", envelope.CurrentVer, inst, payload)
		sig, err := s.Sign(msg)
		switch {
		case err != nil:
			fmt.Printf("payload %7d bytes, signing input %d bytes  FAILED: %v\n", n, len(msg), err)
			failed = true
		case !ed25519.Verify(pub, msg, sig):
			fmt.Printf("payload %7d bytes, signing input %d bytes  FAILED: the signature doesn't verify with crypto/ed25519\n", n, len(msg))
			failed = true
		default:
			fmt.Printf("payload %7d bytes, signing input %d bytes  OK: standard Ed25519 signature, verified with crypto/ed25519 (key %s)\n", n, len(msg), s.KeyID())
		}
	}
	if failed {
		os.Exit(1)
	}
}
