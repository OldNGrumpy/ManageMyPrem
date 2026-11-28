// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package ids implements MMP's hash and key-ID formats (LLD Common 3).
package ids

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
)

var reDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
var reUUIDv7 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func FormatDigest(d []byte) string { return "sha256:" + hex.EncodeToString(d) }

func ParseDigest(s string) ([]byte, error) {
	if !reDigest.MatchString(s) {
		return nil, errors.New("ids: bad digest (want sha256: + 64 lowercase hex)")
	}
	return hex.DecodeString(s[7:])
}

func ValidUUIDv7(s string) bool { return reUUIDv7.MatchString(s) }

func prefixHash(prefix string, b []byte) string {
	h := sha256.Sum256(b)
	return prefix + hex.EncodeToString(h[:])[:32]
}

func Ed25519KeyID(pub ed25519.PublicKey) string { return prefixHash("ed25519:", pub) }

// P256KeyID hashes the uncompressed SEC1 point 0x04 || X || Y (65 bytes).
func P256KeyID(pub *ecdsa.PublicKey) (string, error) {
	k, err := pub.ECDH()
	if err != nil {
		return "", err
	}
	return prefixHash("p256:", k.Bytes()), nil
}

func WebAuthnKeyID(credentialID []byte) string { return prefixHash("wa:", credentialID) }
