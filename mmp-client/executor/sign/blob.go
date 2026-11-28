// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package sign

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
)

// ParseECCPublicBlob reads a BCRYPT_ECCKEY_BLOB (magic, cbKey, X, Y) for P-256.
func ParseECCPublicBlob(b []byte) (*ecdsa.PublicKey, error) {
	if len(b) < 8 {
		return nil, errors.New("sign: ECC blob too short")
	}
	cb := binary.LittleEndian.Uint32(b[4:8])
	if cb != 32 || len(b) < 8+64 {
		return nil, fmt.Errorf("sign: ECC blob key size %d, want 32 (P-256)", cb)
	}
	pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(b[8:40]), Y: new(big.Int).SetBytes(b[40:72])}
	if !pub.Curve.IsOnCurve(pub.X, pub.Y) {
		return nil, errors.New("sign: ECC blob point not on P-256")
	}
	return pub, nil
}
