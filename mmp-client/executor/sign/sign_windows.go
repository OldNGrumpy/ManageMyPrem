// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build windows

package sign

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"

	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/payload"
)

// TPM key parameters (LLD Client 2.2, D3, W6).
const (
	TPMProvider = "Microsoft Platform Crypto Provider"
	TPMKeyName  = "MMP-executor"

	ncryptMachineKeyFlag = 0x20
	nteBadKeyset         = 0x80090016
	nteNoKey             = 0x8009000D
)

var (
	ncrypt                        = windows.NewLazySystemDLL("ncrypt.dll")
	procNCryptOpenStorageProvider = ncrypt.NewProc("NCryptOpenStorageProvider")
	procNCryptOpenKey             = ncrypt.NewProc("NCryptOpenKey")
	procNCryptCreatePersistedKey  = ncrypt.NewProc("NCryptCreatePersistedKey")
	procNCryptFinalizeKey         = ncrypt.NewProc("NCryptFinalizeKey")
	procNCryptSignHash            = ncrypt.NewProc("NCryptSignHash")
	procNCryptExportKey           = ncrypt.NewProc("NCryptExportKey")
	procNCryptDeleteKey           = ncrypt.NewProc("NCryptDeleteKey")
	procNCryptFreeObject          = ncrypt.NewProc("NCryptFreeObject")
)

// ErrNoTPM means the Platform Crypto Provider can't be opened: no TPM 2.0, or it is disabled. There is no fallback
// to a software key (slice 3a decision): the executor doesn't start and the install fails.
var ErrNoTPM = errors.New("sign: no usable TPM (Microsoft Platform Crypto Provider unavailable); es256-tpm needs a TPM 2.0, no software fallback")

func secErr(op string, r uintptr) error {
	if r == 0 {
		return nil
	}
	return fmt.Errorf("%s: SECURITY_STATUS 0x%08x", op, uint32(r))
}

func openProvider() (uintptr, error) {
	var prov uintptr
	r, _, _ := procNCryptOpenStorageProvider.Call(uintptr(unsafe.Pointer(&prov)),
		uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(TPMProvider))), 0)
	if r != 0 {
		return 0, fmt.Errorf("%w (0x%08x)", ErrNoTPM, uint32(r))
	}
	return prov, nil
}

// tpmSigner signs with the persisted machine key: SHA-256 of the signing input, NCryptSignHash, 64-byte r||s.
type tpmSigner struct {
	mu  sync.Mutex
	key uintptr
	pub *ecdsa.PublicKey
	id  string
}

func (s *tpmSigner) KeyID() string            { return s.id }
func (s *tpmSigner) Alg() string              { return "es256" }
func (s *tpmSigner) Public() crypto.PublicKey { return s.pub }

func (s *tpmSigner) Sign(msg []byte) ([]byte, error) {
	h := sha256.Sum256(msg)
	s.mu.Lock()
	defer s.mu.Unlock()
	sig := make([]byte, 64)
	var n uint32
	r, _, _ := procNCryptSignHash.Call(s.key, 0, uintptr(unsafe.Pointer(&h[0])), 32,
		uintptr(unsafe.Pointer(&sig[0])), 64, uintptr(unsafe.Pointer(&n)), 0)
	if err := secErr("NCryptSignHash", r); err != nil {
		return nil, err
	}
	if n != 64 {
		return nil, fmt.Errorf("sign: TPM returned a %d-byte signature, want 64 (r||s)", n)
	}
	return sig, nil
}

// LoadOrCreateTPM opens the executor's machine key in the TPM, creating it (non-exportable, ECDSA P-256) at the
// first start (LLD Client 3). The key is checked once: it must sign, the signature must verify as es256 against the
// exported public key, and the private key must not be exportable.
func LoadOrCreateTPM(installationID string) (*Key, error) {
	prov, err := openProvider()
	if err != nil {
		return nil, err
	}
	defer procNCryptFreeObject.Call(prov)
	name := uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(TPMKeyName)))
	var key uintptr
	r, _, _ := procNCryptOpenKey.Call(prov, uintptr(unsafe.Pointer(&key)), name, 0, ncryptMachineKeyFlag)
	if uint32(r) == nteBadKeyset || uint32(r) == nteNoKey {
		r, _, _ = procNCryptCreatePersistedKey.Call(prov, uintptr(unsafe.Pointer(&key)),
			uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("ECDSA_P256"))), name, 0, ncryptMachineKeyFlag)
		if err := secErr("NCryptCreatePersistedKey", r); err != nil {
			return nil, err
		}
		if r, _, _ = procNCryptFinalizeKey.Call(key, 0); r != 0 {
			procNCryptFreeObject.Call(key)
			return nil, secErr("NCryptFinalizeKey", r)
		}
	} else if err := secErr("NCryptOpenKey", r); err != nil {
		return nil, err
	}
	pub, err := exportPublic(key)
	if err != nil {
		procNCryptFreeObject.Call(key)
		return nil, err
	}
	id, err := ids.P256KeyID(pub)
	if err != nil {
		procNCryptFreeObject.Call(key)
		return nil, err
	}
	s := &tpmSigner{key: key, pub: pub, id: id}
	if err := selfCheck(s); err != nil {
		procNCryptFreeObject.Call(key)
		return nil, err
	}
	ek, err := pub.ECDH()
	if err != nil {
		procNCryptFreeObject.Call(key)
		return nil, err
	}
	raw := ek.Bytes() // 65-byte uncompressed point (Common 4.2)
	return FromSigner(s, payload.ExecutorKey{KeyID: id, Alg: "es256", Pub: envelope.B64.EncodeToString(raw)}, installationID), nil
}

func exportPublic(key uintptr) (*ecdsa.PublicKey, error) {
	blobType := uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("ECCPUBLICBLOB")))
	var n uint32
	procNCryptExportKey.Call(key, 0, blobType, 0, 0, 0, uintptr(unsafe.Pointer(&n)), 0)
	if n < 8+64 {
		return nil, errors.New("sign: ECCPUBLICBLOB too short")
	}
	blob := make([]byte, n)
	r, _, _ := procNCryptExportKey.Call(key, 0, blobType, 0, uintptr(unsafe.Pointer(&blob[0])), uintptr(n), uintptr(unsafe.Pointer(&n)), 0)
	if err := secErr("NCryptExportKey", r); err != nil {
		return nil, err
	}
	return ParseECCPublicBlob(blob[:n])
}

func selfCheck(s *tpmSigner) error {
	msg := make([]byte, 32)
	rand.Read(msg)
	sig, err := s.Sign(msg)
	if err != nil {
		return err
	}
	h := sha256.Sum256(msg)
	if !ecdsa.Verify(s.pub, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return errors.New("sign: TPM signature doesn't verify as es256")
	}
	var n uint32
	r, _, _ := procNCryptExportKey.Call(s.key, 0, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("ECCPRIVATEBLOB"))), 0, 0, 0, uintptr(unsafe.Pointer(&n)), 0)
	if r == 0 && n > 0 {
		return errors.New("sign: the TPM key's private part is exportable; refusing it")
	}
	return nil
}

// DeleteTPMKey deletes the executor's machine key (uninstall; needs the account that may delete it, SYSTEM).
func DeleteTPMKey() error {
	prov, err := openProvider()
	if err != nil {
		return err
	}
	defer procNCryptFreeObject.Call(prov)
	var key uintptr
	r, _, _ := procNCryptOpenKey.Call(prov, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(TPMKeyName))), 0, ncryptMachineKeyFlag)
	if uint32(r) == nteBadKeyset || uint32(r) == nteNoKey {
		return nil
	}
	if err := secErr("NCryptOpenKey", r); err != nil {
		return err
	}
	r, _, _ = procNCryptDeleteKey.Call(key, 0) // frees the handle too
	return secErr("NCryptDeleteKey", r)
}
