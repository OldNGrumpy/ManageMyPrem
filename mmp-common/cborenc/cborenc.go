// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package cborenc is a minimal CBOR encoder (RFC 8949, definite lengths only) for the few WebAuthn structures MMP
// builds itself: a COSE public key and an attestation object (fmt, attStmt, authData) when mmp-approve's libfido2
// backend or the test authenticator registers a credential. MMP never parses CBOR outside the server's registration
// path, which uses go-webauthn (LLD Common 6.6, F3).
package cborenc

import (
	"encoding/binary"
	"fmt"
)

// Map is an ordered CBOR map of {key, value} pairs; maps keep the order given (WebAuthn's canonical CTAP2 order is
// the caller's job).
type Map [][2]any

// Marshal encodes v: int, int64, uint32, []byte, string, bool, []any, Map. Anything else is an error.
func Marshal(v any) ([]byte, error) {
	var b []byte
	return enc(b, v)
}

func head(b []byte, major byte, n uint64) []byte {
	m := major << 5
	switch {
	case n < 24:
		return append(b, m|byte(n))
	case n <= 0xff:
		return append(b, m|24, byte(n))
	case n <= 0xffff:
		return binary.BigEndian.AppendUint16(append(b, m|25), uint16(n))
	case n <= 0xffffffff:
		return binary.BigEndian.AppendUint32(append(b, m|26), uint32(n))
	}
	return binary.BigEndian.AppendUint64(append(b, m|27), n)
}

func enc(b []byte, v any) ([]byte, error) {
	switch x := v.(type) {
	case int:
		return enc(b, int64(x))
	case uint32:
		return head(b, 0, uint64(x)), nil
	case int64:
		if x >= 0 {
			return head(b, 0, uint64(x)), nil
		}
		return head(b, 1, uint64(-1-x)), nil
	case []byte:
		return append(head(b, 2, uint64(len(x))), x...), nil
	case string:
		return append(head(b, 3, uint64(len(x))), x...), nil
	case bool:
		if x {
			return append(b, 0xf5), nil
		}
		return append(b, 0xf4), nil
	case []any:
		b = head(b, 4, uint64(len(x)))
		for _, e := range x {
			var err error
			if b, err = enc(b, e); err != nil {
				return nil, err
			}
		}
		return b, nil
	case Map:
		b = head(b, 5, uint64(len(x)))
		for _, p := range x {
			var err error
			if b, err = enc(b, p[0]); err != nil {
				return nil, err
			}
			if b, err = enc(b, p[1]); err != nil {
				return nil, err
			}
		}
		return b, nil
	}
	return nil, fmt.Errorf("cborenc: unsupported type %T", v)
}
