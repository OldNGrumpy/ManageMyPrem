// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/term"

	"mmp/common/envelope"
	"mmp/server/internal/keyspec"
	"mmp/server/internal/yubikey"
)

// driver opens YubiKeys (PC/SC); a variable for tests.
var driver yubikey.Driver = yubikey.PCSC{}

// secret reads a PIN or management key from the terminal without echo. It is never taken from the environment: the
// YubiKey backend has no test shortcut (real hardware is tested by hand).
func secret(prompt string) string {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		die(errors.New("no terminal to read the " + prompt + " from"))
	}
	fmt.Fprintf(os.Stderr, "%s: ", prompt)
	b, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		die(err)
	}
	return string(b)
}

func openCard(serial uint32) yubikey.Card {
	c, err := driver.Open(serial)
	if err != nil {
		die(err)
	}
	return c
}

func ykEntry(keyID string, pub []byte, label string) []byte {
	b, _ := json.MarshalIndent(map[string]string{"key_id": keyID, "pub": envelope.B64.EncodeToString(pub), "name": label}, "", "  ")
	return append(b, '\n')
}

func ykAttestation(c yubikey.Card, slot byte) {
	a, err := c.Attest(slot)
	if err != nil {
		fmt.Printf("attestation  NOT VERIFIED: %v\n", err)
		return
	}
	fmt.Printf("attestation  verified against Yubico's PIV roots: YubiKey %d, firmware %s, generated on the YubiKey %v, PIN always %v, touch always %v\n",
		a.Serial, a.Firmware, a.Generated, a.PINAlways, a.TouchAlways)
}

// ykGenerate is mmp-sign key generate --yubikey (N344): an Ed25519 key generated in the slot, PIN policy always,
// touch policy always; it prints the key ID and the POLICY entry. The management key is typed (hex) or read from the
// YubiKey behind the PIN; neither is stored.
func ykGenerate(slotName string, serial uint32, label, entry string, replace bool, mkMode string) {
	slot, err := yubikey.ParseSlot(slotName)
	if err != nil {
		die(err)
	}
	// N361: piv-go holds a PC/SC transaction while a YubiKey is open, and Windows resets a card whose transaction
	// sits idle for a few seconds; so the card is closed while the management key or PIN is typed, and opened again.
	c := openCard(serial)
	if err := yubikey.CheckFirmware(c); err != nil {
		c.Close()
		die(err)
	}
	sn, _ := c.Serial()
	c.Close()
	var mk []byte
	var pin string
	switch mkMode {
	case "prompt":
		mk, err = hex.DecodeString(strings.TrimSpace(secret(fmt.Sprintf("PIV management key of YubiKey %d (hex)", sn))))
		if err != nil {
			die(errors.New("the management key is hex (48 or 64 hex digits)"))
		}
	case "pin-protected":
		pin = secret(fmt.Sprintf("PIV PIN of YubiKey %d", sn))
	default:
		die(errors.New("--management-key prompt|pin-protected"))
	}
	c = openCard(sn)
	defer c.Close()
	if mkMode == "pin-protected" {
		if mk, err = c.ManagementKeyFromPIN(pin); err != nil {
			die(err)
		}
		pin = ""
		if mk == nil {
			die(errors.New("this YubiKey keeps no PIN-protected management key (use --management-key prompt)"))
		}
	}
	if replace {
		fmt.Printf("WARNING: --replace-slot overwrites the key in slot %s of YubiKey %d; a key listed in a POLICY is lost for good.\n", yubikey.SlotName(slot), sn)
	}
	fmt.Println("generating an Ed25519 key on the YubiKey (this takes a few seconds; touch it if it blinks)")
	g, err := yubikey.Generate(c, slot, mk, replace)
	for i := range mk {
		mk[i] = 0
	}
	if err != nil {
		die(err)
	}
	if label == "" {
		label = fmt.Sprintf("YubiKey %d", g.Serial)
	}
	e := ykEntry(g.KeyID, g.Public, label)
	if entry != "" {
		if err := os.WriteFile(entry, e, 0o644); err != nil {
			die(err)
		}
	}
	fmt.Printf("YubiKey      %d slot %s\nkey ID       %s\npublic key   %s\npolicy       Ed25519 generated on the YubiKey, PIN always, touch always\n",
		g.Serial, yubikey.SlotName(slot), g.KeyID, envelope.B64.EncodeToString(g.Public))
	ykAttestation(c, slot)
	fmt.Printf("POLICY entry:\n%s", e)
}

// ykShow is mmp-sign key show --yubikey: the slot's key ID, policy and attestation (no PIN needed).
func ykShow(slotName string, serial uint32, label string) {
	slot, err := yubikey.ParseSlot(slotName)
	if err != nil {
		die(err)
	}
	c := openCard(serial)
	defer c.Close()
	s, err := yubikey.NewSigner(c, slot, nil, nil)
	if err != nil {
		die(err)
	}
	pub := s.Public().(ed25519.PublicKey)
	if label == "" {
		label = fmt.Sprintf("YubiKey %d", s.Serial)
	}
	v := c.Version()
	fmt.Printf("YubiKey      %d slot %s, firmware %d.%d.%d\nkey ID       %s\npublic key   %s\npolicy       Ed25519 generated on the YubiKey, PIN always, touch always\n",
		s.Serial, yubikey.SlotName(slot), v[0], v[1], v[2], s.KeyID(), envelope.B64.EncodeToString(pub))
	ykAttestation(c, slot)
	fmt.Printf("POLICY entry:\n%s", ykEntry(s.KeyID(), pub, label))
}

// ykSigner opens yubikey[:SLOT][@SERIAL] for mmp-sign sign. The card stays open until the process ends.
func ykSigner(sp keyspec.Spec) *yubikey.Signer {
	slotName := sp.Slot
	var serial uint64
	if sp.Serial != "" {
		var err error
		if serial, err = strconv.ParseUint(sp.Serial, 10, 32); err != nil {
			die(fmt.Errorf("yubikey@%s: the serial is a number", sp.Serial))
		}
	}
	slot, err := yubikey.ParseSlot(slotName)
	if err != nil {
		die(err)
	}
	c := openCard(uint32(serial))
	sn, _ := c.Serial()
	s, err := yubikey.NewSigner(c, slot, func() (string, error) {
		return secret(fmt.Sprintf("PIV PIN of YubiKey %d", sn)), nil
	}, func() { fmt.Fprintln(os.Stderr, "touch the YubiKey now (it blinks)") })
	c.Close() // N361: not held open (and in a PC/SC transaction) while the PIN is typed; each signature reopens it
	if err != nil {
		die(err)
	}
	s.Reopen = func() (yubikey.Card, error) { return driver.Open(sn) }
	fmt.Fprintf(os.Stderr, "YubiKey %d slot %s: key %s\n", s.Serial, yubikey.SlotName(slot), s.KeyID())
	return s
}
