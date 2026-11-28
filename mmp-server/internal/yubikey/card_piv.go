// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build windows || (linux && pcsc)

package yubikey

import (
	"crypto"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"

	"github.com/go-piv/piv-go/v2/piv" // Apache-2.0
)

// PCSC opens YubiKeys over PC/SC with piv-go.
type PCSC struct{}

type pivCard struct{ yk *piv.YubiKey }

// Open opens the YubiKey with the serial, or the only YubiKey present when serial is 0.
func (PCSC) Open(serial uint32) (Card, error) {
	names, err := piv.Cards()
	if err != nil {
		return nil, fmt.Errorf("yubikey: PC/SC: %w", err)
	}
	var found []*piv.YubiKey
	var serials []string
	for _, n := range names {
		if !strings.Contains(strings.ToLower(n), "yubikey") {
			continue
		}
		yk, err := piv.Open(n)
		if err != nil {
			continue
		}
		s, err := yk.Serial()
		if err != nil || serial != 0 && s != serial {
			yk.Close()
			continue
		}
		found = append(found, yk)
		serials = append(serials, fmt.Sprint(s))
	}
	switch {
	case len(found) == 1:
		return &pivCard{found[0]}, nil
	case len(found) == 0 && serial != 0:
		return nil, fmt.Errorf("yubikey: no YubiKey with serial %d", serial)
	case len(found) == 0:
		return nil, errors.New("yubikey: no YubiKey found (plugged in? on Linux: pcscd running?)")
	}
	for _, yk := range found {
		yk.Close()
	}
	return nil, fmt.Errorf("yubikey: several YubiKeys (serials %s): name one with @SERIAL", strings.Join(serials, ", "))
}

func pivSlot(b byte) piv.Slot {
	switch b {
	case 0x9a:
		return piv.SlotAuthentication
	case 0x9c:
		return piv.SlotSignature
	case 0x9d:
		return piv.SlotKeyManagement
	case 0x9e:
		return piv.SlotCardAuthentication
	}
	s, _ := piv.RetiredKeyManagementSlot(uint32(b))
	return s
}

func (c *pivCard) Serial() (uint32, error) { return c.yk.Serial() }

func (c *pivCard) Version() [3]int {
	v := c.yk.Version()
	return [3]int{v.Major, v.Minor, v.Patch}
}

func (c *pivCard) KeyInfo(slot byte) (KeyInfo, error) {
	ki, err := c.yk.KeyInfo(pivSlot(slot))
	if err != nil {
		if strings.Contains(err.Error(), "6a82") || errors.Is(err, piv.ErrNotFound) {
			return KeyInfo{}, ErrEmptySlot
		}
		return KeyInfo{}, err
	}
	alg := map[piv.Algorithm]string{piv.AlgorithmEd25519: "ed25519", piv.AlgorithmEC256: "ecdsa-p256", piv.AlgorithmEC384: "ecdsa-p384",
		piv.AlgorithmRSA1024: "rsa1024", piv.AlgorithmRSA2048: "rsa2048", piv.AlgorithmX25519: "x25519"}[ki.Algorithm]
	if alg == "" {
		alg = fmt.Sprintf("algorithm %d", ki.Algorithm)
	}
	if ki.PublicKey == nil {
		return KeyInfo{}, ErrEmptySlot
	}
	return KeyInfo{Algorithm: alg, PINAlways: ki.PINPolicy == piv.PINPolicyAlways, TouchAlways: ki.TouchPolicy == piv.TouchPolicyAlways,
		Generated: ki.Origin == piv.OriginGenerated, Public: ki.PublicKey}, nil
}

func (c *pivCard) Generate(mk []byte, slot byte) (ed25519.PublicKey, error) {
	pub, err := c.yk.GenerateKey(mk, pivSlot(slot), piv.Key{Algorithm: piv.AlgorithmEd25519, PINPolicy: piv.PINPolicyAlways,
		TouchPolicy: piv.TouchPolicyAlways})
	if err != nil {
		return nil, err
	}
	ep, ok := pub.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("yubikey: generated a %T, not Ed25519", pub)
	}
	return ep, nil
}

func (c *pivCard) ManagementKeyFromPIN(pin string) ([]byte, error) {
	m, err := c.yk.Metadata(pin)
	if err != nil {
		return nil, err
	}
	if m.ManagementKey == nil {
		return nil, nil
	}
	return *m.ManagementKey, nil
}

func (c *pivCard) Attest(slot byte) (*Attestation, error) {
	ac, err := c.yk.AttestationCertificate()
	if err != nil {
		return nil, err
	}
	sc, err := c.yk.Attest(pivSlot(slot))
	if err != nil {
		return nil, err
	}
	a, err := piv.Verify(ac, sc)
	if err != nil {
		return nil, fmt.Errorf("yubikey: attestation doesn't verify against Yubico's roots: %w", err)
	}
	return &Attestation{Serial: a.Serial, Firmware: fmt.Sprintf("%d.%d.%d", a.Version.Major, a.Version.Minor, a.Version.Patch),
		PINAlways: a.PINPolicy == piv.PINPolicyAlways, TouchAlways: a.TouchPolicy == piv.TouchPolicyAlways,
		Generated: true}, nil // Yubico attests only keys generated on the card
}

func (c *pivCard) Sign(slot byte, pub ed25519.PublicKey, pin func() (string, error), msg []byte) ([]byte, error) {
	pk, err := c.yk.PrivateKey(pivSlot(slot), pub, piv.KeyAuth{PINPrompt: pin, PINPolicy: piv.PINPolicyAlways})
	if err != nil {
		return nil, err
	}
	s, ok := pk.(crypto.Signer)
	if !ok {
		return nil, errors.New("yubikey: the slot's key can't sign")
	}
	return s.Sign(nil, msg, crypto.Hash(0))
}

func (c *pivCard) Close() error { return c.yk.Close() }
