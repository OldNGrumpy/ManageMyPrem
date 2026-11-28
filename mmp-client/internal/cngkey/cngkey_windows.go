// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build windows

package cngkey

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	machineKeyFlag   = 0x20       // NCRYPT_MACHINE_KEY_FLAG
	daclSecurityInfo = 0x4        // DACL_SECURITY_INFORMATION, the flags of NCryptSetProperty for the security descriptor
	eccP256PublicMag = 0x31534345 // BCRYPT_ECDSA_PUBLIC_P256_MAGIC "ECS1"
)

var (
	ncrypt                        = windows.NewLazySystemDLL("ncrypt.dll")
	procNCryptOpenStorageProvider = ncrypt.NewProc("NCryptOpenStorageProvider")
	procNCryptOpenKey             = ncrypt.NewProc("NCryptOpenKey")
	procNCryptCreatePersistedKey  = ncrypt.NewProc("NCryptCreatePersistedKey")
	procNCryptSetProperty         = ncrypt.NewProc("NCryptSetProperty")
	procNCryptFinalizeKey         = ncrypt.NewProc("NCryptFinalizeKey")
	procNCryptSignHash            = ncrypt.NewProc("NCryptSignHash")
	procNCryptExportKey           = ncrypt.NewProc("NCryptExportKey")
	procNCryptDeleteKey           = ncrypt.NewProc("NCryptDeleteKey")
	procNCryptFreeObject          = ncrypt.NewProc("NCryptFreeObject")
)

func secErr(op string, r uintptr) error {
	if r == 0 {
		return nil
	}
	return fmt.Errorf("cngkey: %s: SECURITY_STATUS 0x%08x", op, uint32(r))
}

func utf16(s string) uintptr { return uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(s))) }

func provider(name string) (uintptr, error) {
	var p uintptr
	r, _, _ := procNCryptOpenStorageProvider.Call(uintptr(unsafe.Pointer(&p)), utf16(name), 0)
	return p, secErr("NCryptOpenStorageProvider "+name, r)
}

// Create makes a new non-exportable ECDSA P-256 machine key named name: in the TPM when the Platform Crypto
// Provider takes it, else in the software KSP. Its DACL gives SYSTEM and Administrators full control and the
// agent's service SID read (use) access. Executor only (it needs the right to create machine keys).
func Create(name, agentSID string) (*Ref, error) {
	if !ValidName(name) {
		return nil, fmt.Errorf("cngkey: key name %q", name)
	}
	if _, err := windows.StringToSid(agentSID); err != nil {
		return nil, fmt.Errorf("cngkey: agent SID %q: %w", agentSID, err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;" + agentSID + ")")
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, prov := range []string{TPMProvider, SoftwareProvider} {
		if err := create(prov, name, sd); err != nil {
			errs = append(errs, err)
			continue
		}
		return &Ref{Provider: prov, Name: name, Storage: Storage(prov)}, nil
	}
	return nil, errors.Join(errs...)
}

func create(prov, name string, sd *windows.SECURITY_DESCRIPTOR) error {
	p, err := provider(prov)
	if err != nil {
		return err
	}
	defer procNCryptFreeObject.Call(p)
	var key uintptr
	r, _, _ := procNCryptCreatePersistedKey.Call(p, uintptr(unsafe.Pointer(&key)), utf16("ECDSA_P256"), utf16(name), 0, machineKeyFlag)
	if err := secErr("NCryptCreatePersistedKey", r); err != nil {
		return err
	}
	r, _, _ = procNCryptSetProperty.Call(key, utf16("Security Descr"), uintptr(unsafe.Pointer(sd)), uintptr(sd.Length()), daclSecurityInfo)
	if err := secErr("NCryptSetProperty(security descriptor)", r); err != nil {
		procNCryptFreeObject.Call(key)
		return err
	}
	r, _, _ = procNCryptFinalizeKey.Call(key, 0)
	if err := secErr("NCryptFinalizeKey", r); err != nil {
		procNCryptFreeObject.Call(key)
		return err
	}
	// Checked once: it signs, and its private part can't be exported.
	s, err := signer(key)
	if err == nil {
		err = check(s)
	}
	if err != nil {
		procNCryptDeleteKey.Call(key, 0)
		return err
	}
	procNCryptFreeObject.Call(key)
	return nil
}

// Delete removes a key the executor created.
func Delete(ref *Ref) error {
	if !ValidName(ref.Name) {
		return fmt.Errorf("cngkey: key name %q", ref.Name)
	}
	p, err := provider(ref.Provider)
	if err != nil {
		return err
	}
	defer procNCryptFreeObject.Call(p)
	var key uintptr
	r, _, _ := procNCryptOpenKey.Call(p, uintptr(unsafe.Pointer(&key)), utf16(ref.Name), 0, machineKeyFlag)
	if err := secErr("NCryptOpenKey", r); err != nil {
		return err
	}
	r, _, _ = procNCryptDeleteKey.Call(key, 0) // frees the handle too
	return secErr("NCryptDeleteKey", r)
}

// Key is an open CNG key: a crypto.Signer for ECDSA P-256 (ASN.1 signatures, as crypto/tls and crypto/x509 want).
type Key struct {
	mu  sync.Mutex
	h   uintptr
	pub *ecdsa.PublicKey
}

// Open opens the agent's key by its reference (the agent's own process).
func Open(ref *Ref) (crypto.Signer, error) {
	p, err := provider(ref.Provider)
	if err != nil {
		return nil, err
	}
	defer procNCryptFreeObject.Call(p)
	var key uintptr
	r, _, _ := procNCryptOpenKey.Call(p, uintptr(unsafe.Pointer(&key)), utf16(ref.Name), 0, machineKeyFlag)
	if err := secErr("NCryptOpenKey "+ref.Name, r); err != nil {
		return nil, err
	}
	k, err := signer(key)
	if err != nil {
		procNCryptFreeObject.Call(key)
		return nil, err
	}
	return k, nil
}

func signer(key uintptr) (*Key, error) {
	pub, err := exportPublic(key)
	if err != nil {
		return nil, err
	}
	return &Key{h: key, pub: pub}, nil
}

func (k *Key) Public() crypto.PublicKey { return k.pub }

// Sign signs a SHA-256 digest (the only hash a P-256 TLS 1.3 or CSR signature uses here).
func (k *Key) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts != nil && opts.HashFunc() != crypto.SHA256 || len(digest) != 32 {
		return nil, fmt.Errorf("cngkey: only SHA-256 digests (got %v, %d bytes)", opts, len(digest))
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	sig := make([]byte, 64)
	var n uint32
	r, _, _ := procNCryptSignHash.Call(k.h, 0, uintptr(unsafe.Pointer(&digest[0])), 32, uintptr(unsafe.Pointer(&sig[0])), 64,
		uintptr(unsafe.Pointer(&n)), 0)
	if err := secErr("NCryptSignHash", r); err != nil {
		return nil, err
	}
	if n != 64 {
		return nil, fmt.Errorf("cngkey: %d-byte signature, want 64 (r||s)", n)
	}
	return asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])})
}

// Close frees the handle.
func (k *Key) Close() { procNCryptFreeObject.Call(k.h) }

func exportPublic(key uintptr) (*ecdsa.PublicKey, error) {
	var n uint32
	procNCryptExportKey.Call(key, 0, utf16("ECCPUBLICBLOB"), 0, 0, 0, uintptr(unsafe.Pointer(&n)), 0)
	if n < 8+64 {
		return nil, errors.New("cngkey: ECCPUBLICBLOB too short")
	}
	blob := make([]byte, n)
	r, _, _ := procNCryptExportKey.Call(key, 0, utf16("ECCPUBLICBLOB"), 0, uintptr(unsafe.Pointer(&blob[0])), uintptr(n), uintptr(unsafe.Pointer(&n)), 0)
	if err := secErr("NCryptExportKey", r); err != nil {
		return nil, err
	}
	if binary.LittleEndian.Uint32(blob[0:4]) != eccP256PublicMag || binary.LittleEndian.Uint32(blob[4:8]) != 32 || len(blob) < 72 {
		return nil, errors.New("cngkey: not a P-256 public key blob")
	}
	pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(blob[8:40]), Y: new(big.Int).SetBytes(blob[40:72])}
	if !pub.Curve.IsOnCurve(pub.X, pub.Y) {
		return nil, errors.New("cngkey: public key not on P-256")
	}
	return pub, nil
}

func check(k *Key) error {
	msg := make([]byte, 32)
	rand.Read(msg)
	h := sha256.Sum256(msg)
	sig, err := k.Sign(nil, h[:], crypto.SHA256)
	if err != nil {
		return err
	}
	if !ecdsa.VerifyASN1(k.pub, h[:], sig) {
		return errors.New("cngkey: the key's signature doesn't verify")
	}
	var n uint32
	r, _, _ := procNCryptExportKey.Call(k.h, 0, utf16("ECCPRIVATEBLOB"), 0, 0, 0, uintptr(unsafe.Pointer(&n)), 0)
	if r == 0 && n > 0 {
		return errors.New("cngkey: the private key is exportable; refusing it")
	}
	return nil
}
