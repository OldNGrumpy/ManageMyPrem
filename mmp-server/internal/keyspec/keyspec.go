// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package keyspec parses mmp-sign's --key values (N344, N359), shared by the key backends:
//
//	file:PATH                    a passphrase-protected key file
//	yubikey[:SLOT][@SERIAL]      a YubiKey PIV slot (default 9c), serial in decimal
//	openpgp[@SERIAL]             an OpenPGP card's signature key, serial as the card prints it (8 hex digits)
package keyspec

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Spec is one parsed --key value.
type Spec struct {
	Kind   string // file, yubikey, openpgp
	Path   string // file
	Slot   string // yubikey: the slot name ("9c" by default)
	Serial string // yubikey: decimal; openpgp: 8 upper-case hex digits; "" = the only card present
}

var openpgpSerial = regexp.MustCompile(`^[0-9A-Fa-f]{8}$`)

// Parse reads a --key value.
func Parse(s string) (Spec, error) {
	if p, ok := strings.CutPrefix(s, "file:"); ok {
		if p == "" {
			return Spec{}, fmt.Errorf("key %q: file:PATH needs a path", s)
		}
		return Spec{Kind: "file", Path: p}, nil
	}
	head, serial, hasSerial := strings.Cut(s, "@")
	if hasSerial && serial == "" {
		return Spec{}, fmt.Errorf("key %q: empty serial after @", s)
	}
	kind, arg, hasArg := strings.Cut(head, ":")
	switch kind {
	case "yubikey":
		sp := Spec{Kind: "yubikey", Slot: "9c"}
		if hasArg {
			if arg == "" {
				return Spec{}, fmt.Errorf("key %q: empty slot after yubikey:", s)
			}
			sp.Slot = strings.ToLower(arg)
		}
		if hasSerial {
			if _, err := strconv.ParseUint(serial, 10, 32); err != nil {
				return Spec{}, fmt.Errorf("key %q: a YubiKey serial is a decimal number", s)
			}
			sp.Serial = serial
		}
		return sp, nil
	case "openpgp":
		if hasArg {
			return Spec{}, fmt.Errorf("key %q: an OpenPGP card has one signature key (openpgp[@SERIAL], no slot)", s)
		}
		sp := Spec{Kind: "openpgp"}
		if hasSerial {
			if !openpgpSerial.MatchString(serial) {
				return Spec{}, fmt.Errorf("key %q: an OpenPGP card serial is 8 hex digits (as the card prints it)", s)
			}
			sp.Serial = strings.ToUpper(serial)
		}
		return sp, nil
	}
	return Spec{}, fmt.Errorf("unknown key backend %q (file:PATH, yubikey[:SLOT][@SERIAL] or openpgp[@SERIAL])", s)
}
