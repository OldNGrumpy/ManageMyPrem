// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package keyspec

import "testing"

func TestParse(t *testing.T) {
	good := map[string]Spec{
		"file:C:\\lab\\lab-root.key": {Kind: "file", Path: "C:\\lab\\lab-root.key"},
		"yubikey":                    {Kind: "yubikey", Slot: "9c"},
		"yubikey:9A":                 {Kind: "yubikey", Slot: "9a"},
		"yubikey@12345678":           {Kind: "yubikey", Slot: "9c", Serial: "12345678"},
		"yubikey:9c@12345678":        {Kind: "yubikey", Slot: "9c", Serial: "12345678"},
		"openpgp":                    {Kind: "openpgp"},
		"openpgp@00062385":           {Kind: "openpgp", Serial: "00062385"},
		"openpgp@deadBEEF":           {Kind: "openpgp", Serial: "DEADBEEF"},
	}
	for in, want := range good {
		got, err := Parse(in)
		if err != nil || got != want {
			t.Errorf("%s: %+v %v", in, got, err)
		}
	}
	for _, in := range []string{"file:", "yubikey@", "yubikey:@1", "yubikey@abc", "openpgp:1", "openpgp@123", "openpgp@xyz12345", "pkcs11:x", "lab-root"} {
		if _, err := Parse(in); err == nil {
			t.Errorf("%s accepted", in)
		}
	}
}
