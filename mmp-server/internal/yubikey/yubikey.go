// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package yubikey is mmp-sign's YubiKey backend (LLD Server 6.1, N344, decided 26 Nov): PIV with Ed25519,
// which YubiKey firmware 5.7 and later has, over PC/SC (Windows: winscard, built in; Linux: pcscd, a cgo build
// with -tags pcsc). Keys are generated on the YubiKey and never leave it; every key mmp-sign uses must have been
// generated there (not imported), with PIN policy always and touch policy always, so each signature needs the PIN
// and a touch. The backup is a second YubiKey listed in the POLICY as another key.
//
// The logic here (firmware and policy checks, key IDs, the signer) works on the Card interface; the real card is
// piv-go (github.com/go-piv/piv-go/v2, Apache-2.0) in card_piv.go, tests use a fake.
package yubikey

import (
	"crypto"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"mmp/common/ids"
)

// MinFirmware is the first YubiKey firmware with Ed25519 in PIV.
var MinFirmware = [3]int{5, 7, 0}

// ErrEmptySlot: no key in the slot.
var ErrEmptySlot = errors.New("yubikey: no key in this slot")

// KeyInfo is what the card says about a slot (PIV GET METADATA, firmware 5.3+).
type KeyInfo struct {
	Algorithm   string // "ed25519", or another algorithm's name
	PINAlways   bool
	TouchAlways bool
	Generated   bool // generated on the card, not imported
	Public      crypto.PublicKey
}

// Attestation is the card's statement about a slot's key, checked against Yubico's PIV attestation roots.
type Attestation struct {
	Serial      uint32
	Firmware    string
	PINAlways   bool
	TouchAlways bool
	Generated   bool
}

// Card is one YubiKey's PIV application.
type Card interface {
	Serial() (uint32, error)
	Version() [3]int
	KeyInfo(slot byte) (KeyInfo, error)
	// Generate makes an Ed25519 key in slot with PIN policy always and touch policy always, authenticated with the
	// management key.
	Generate(managementKey []byte, slot byte) (ed25519.PublicKey, error)
	// ManagementKeyFromPIN reads a management key the YubiKey keeps PIN-protected (ykman's --protect); nil if none.
	ManagementKeyFromPIN(pin string) ([]byte, error)
	// Attest returns the slot's attestation, verified against Yubico's roots.
	Attest(slot byte) (*Attestation, error)
	// Sign signs msg (Ed25519, the whole message) with the slot's key; pin is asked for when the card needs it.
	Sign(slot byte, pub ed25519.PublicKey, pin func() (string, error), msg []byte) ([]byte, error)
	Close() error
}

// Driver lists and opens YubiKeys.
type Driver interface {
	// Open opens the YubiKey with that serial, or the only one present (serial 0).
	Open(serial uint32) (Card, error)
}

// ParseSlot reads a PIV slot: 9a, 9c (the default: digital signature), 9d, 9e, or a retired slot 82..95.
func ParseSlot(s string) (byte, error) {
	s = strings.ToLower(strings.TrimPrefix(strings.ToLower(s), "0x"))
	v, err := strconv.ParseUint(s, 16, 8)
	if err == nil {
		switch b := byte(v); {
		case b == 0x9a, b == 0x9c, b == 0x9d, b == 0x9e, b >= 0x82 && b <= 0x95:
			return b, nil
		}
	}
	return 0, fmt.Errorf("yubikey: slot %q (9a, 9c, 9d, 9e or 82..95)", s)
}

// SlotName is the slot's hex name.
func SlotName(b byte) string { return fmt.Sprintf("%02x", b) }

// CheckFirmware refuses a YubiKey without Ed25519 in PIV.
func CheckFirmware(c Card) error {
	v := c.Version()
	for i := range 3 {
		if v[i] != MinFirmware[i] {
			if v[i] < MinFirmware[i] {
				return fmt.Errorf("yubikey: firmware %d.%d.%d has no Ed25519 in PIV; mmp-sign needs YubiKey firmware %d.%d or later (N344)",
					v[0], v[1], v[2], MinFirmware[0], MinFirmware[1])
			}
			return nil
		}
	}
	return nil
}

// CheckPolicy refuses a slot key mmp-sign mustn't sign with: not Ed25519, imported, or without PIN policy always and
// touch policy always.
func CheckPolicy(ki KeyInfo) error {
	var bad []string
	if ki.Algorithm != "ed25519" {
		bad = append(bad, "algorithm "+ki.Algorithm+" (Ed25519 needed)")
	}
	if !ki.Generated {
		bad = append(bad, "imported key (it must be generated on the YubiKey)")
	}
	if !ki.PINAlways {
		bad = append(bad, "PIN policy isn't always")
	}
	if !ki.TouchAlways {
		bad = append(bad, "touch policy isn't always")
	}
	if len(bad) > 0 {
		return errors.New("yubikey: the slot's key doesn't meet mmp-sign's policy: " + strings.Join(bad, "; "))
	}
	if _, ok := ki.Public.(ed25519.PublicKey); !ok {
		return errors.New("yubikey: the slot holds no Ed25519 public key")
	}
	return nil
}

// Generated is a new key: its key ID and public key.
type Generated struct {
	KeyID  string
	Public ed25519.PublicKey
	Serial uint32
}

// Generate creates the signing key in slot (N344). An occupied slot is refused unless replace is set. The key is
// checked after generation: Ed25519, generated on the card, PIN always, touch always.
func Generate(c Card, slot byte, managementKey []byte, replace bool) (*Generated, error) {
	if err := CheckFirmware(c); err != nil {
		return nil, err
	}
	if ki, err := c.KeyInfo(slot); err == nil && ki.Public != nil && !replace {
		return nil, fmt.Errorf("yubikey: slot %s already holds a key (%s); refusing to overwrite it without --replace-slot", SlotName(slot), ki.Algorithm)
	} else if err != nil && !errors.Is(err, ErrEmptySlot) {
		return nil, err
	}
	pub, err := c.Generate(managementKey, slot)
	if err != nil {
		return nil, err
	}
	ki, err := c.KeyInfo(slot)
	if err != nil {
		return nil, err
	}
	if err := CheckPolicy(ki); err != nil {
		return nil, err
	}
	if !pub.Equal(ki.Public) {
		return nil, errors.New("yubikey: the slot's public key differs from the generated one")
	}
	serial, err := c.Serial()
	if err != nil {
		return nil, err
	}
	return &Generated{KeyID: ids.Ed25519KeyID(pub), Public: pub, Serial: serial}, nil
}

// Signer is a YubiKey slot as an mmp-sign key (mmp/common/signer.Signer).
type Signer struct {
	c      Card
	slot   byte
	pub    ed25519.PublicKey
	id     string
	pin    func() (string, error)
	touch  func()
	Serial uint32
	// Reopen, when set, opens the YubiKey for each signature after the PIN was typed, and Sign closes it again
	// (N361): a card held open sits in a PC/SC transaction, and Windows resets a card whose transaction is idle for
	// a few seconds, as it is while a person types a PIN. Without Reopen the card given to NewSigner is used.
	Reopen func() (Card, error)
}

// NewSigner checks the card and slot (firmware, policy) and returns the signer. pin asks for the PIN (each
// signature: PIN policy always); touch tells the user to touch the YubiKey.
func NewSigner(c Card, slot byte, pin func() (string, error), touch func()) (*Signer, error) {
	if err := CheckFirmware(c); err != nil {
		return nil, err
	}
	ki, err := c.KeyInfo(slot)
	if err != nil {
		if errors.Is(err, ErrEmptySlot) {
			return nil, fmt.Errorf("yubikey: slot %s is empty (mmp-sign key generate --yubikey)", SlotName(slot))
		}
		return nil, err
	}
	if err := CheckPolicy(ki); err != nil {
		return nil, err
	}
	pub := ki.Public.(ed25519.PublicKey)
	serial, err := c.Serial()
	if err != nil {
		return nil, err
	}
	return &Signer{c: c, slot: slot, pub: pub, id: ids.Ed25519KeyID(pub), pin: pin, touch: touch, Serial: serial}, nil
}

func (s *Signer) KeyID() string            { return s.id }
func (s *Signer) Alg() string              { return "ed25519" }
func (s *Signer) Public() crypto.PublicKey { return s.pub }

// Sign signs the signing input and checks the signature against the slot's public key. The PIN is asked for before
// the card is opened (N361); the touch happens inside the signing command.
func (s *Signer) Sign(msg []byte) ([]byte, error) {
	pin, err := s.pin()
	if err != nil {
		return nil, err
	}
	c := s.c
	if s.Reopen != nil {
		if c, err = s.Reopen(); err != nil {
			return nil, err
		}
		defer c.Close()
	}
	if s.touch != nil {
		s.touch()
	}
	sig, err := c.Sign(s.slot, s.pub, func() (string, error) { return pin, nil }, msg)
	if err != nil {
		return nil, fmt.Errorf("yubikey %d slot %s: %w", s.Serial, SlotName(s.slot), err)
	}
	if !ed25519.Verify(s.pub, msg, sig) {
		return nil, errors.New("yubikey: the signature doesn't verify with the slot's public key")
	}
	return sig, nil
}
