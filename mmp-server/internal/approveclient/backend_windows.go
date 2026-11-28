// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build windows

package approveclient

// The Windows backend calls webauthn.dll (Windows 10 1903 and later) through syscalls, without cgo. A desktop
// application passes its own client data JSON, so mmp-approve sets origin "mmp-approve:" (Common 6.3). The
// GetAssertion path is the PoC's (PoC-Approvals, verified with a YubiKey and Windows Hello); MakeCredential follows
// webauthn.h version 1 of each structure and is verified by hand (the slice-2b build notes).

import (
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

func init() { register("windows", func(Options) (Backend, error) { return windowsBackend{}, nil }) }

var (
	modWebAuthn        = syscall.NewLazyDLL("webauthn.dll")
	procGetAssertion   = modWebAuthn.NewProc("WebAuthNAuthenticatorGetAssertion")
	procFreeAssertion  = modWebAuthn.NewProc("WebAuthNFreeAssertion")
	procMakeCredential = modWebAuthn.NewProc("WebAuthNAuthenticatorMakeCredential")
	procFreeAttest     = modWebAuthn.NewProc("WebAuthNFreeCredentialAttestation")
	procAPIVersion     = modWebAuthn.NewProc("WebAuthNGetApiVersionNumber")
	modUser32          = syscall.NewLazyDLL("user32.dll")
	procForeground     = modUser32.NewProc("GetForegroundWindow")
)

// Structure layouts follow webauthn.h (version 1 of each structure); Go's alignment on amd64 and arm64 matches C's.
type waClientData struct {
	Version   uint32
	CbJSON    uint32
	PbJSON    *byte
	HashAlgID *uint16
}

type waCredential struct {
	Version uint32
	CbID    uint32
	PbID    *byte
	Type    *uint16
}

type waCredentials struct {
	Count uint32
	Creds *waCredential
}

type waExtensions struct {
	Count uint32
	Exts  uintptr
}

type waGetAssertionOptions struct {
	Version    uint32
	TimeoutMs  uint32
	CredList   waCredentials
	Extensions waExtensions
	Attachment uint32
	UV         uint32
	Flags      uint32
}

type waAssertion struct {
	Version    uint32
	CbAuthData uint32
	PbAuthData *byte
	CbSig      uint32
	PbSig      *byte
	Credential waCredential
	CbUserID   uint32
	PbUserID   *byte
}

type waRPEntity struct {
	Version uint32
	ID      *uint16
	Name    *uint16
	Icon    *uint16
}

type waUserEntity struct {
	Version     uint32
	CbID        uint32
	PbID        *byte
	Name        *uint16
	Icon        *uint16
	DisplayName *uint16
}

type waCoseParam struct {
	Version uint32
	Type    *uint16
	Alg     int32
}

type waCoseParams struct {
	Count  uint32
	Params *waCoseParam
}

type waMakeCredentialOptions struct {
	Version             uint32
	TimeoutMs           uint32
	ExcludeList         waCredentials
	Extensions          waExtensions
	Attachment          uint32
	RequireResidentKey  int32
	UV                  uint32
	AttestationConveyed uint32
	Flags               uint32
}

type waAttestation struct {
	Version          uint32
	Format           *uint16
	CbAuthData       uint32
	PbAuthData       *byte
	CbAttestation    uint32
	PbAttestation    *byte
	AttestDecodeType uint32
	AttestDecode     uintptr
	CbAttestationObj uint32
	PbAttestationObj *byte
	CbCredentialID   uint32
	PbCredentialID   *byte
}

const (
	uvRequired        = 1
	attachmentAny     = 0
	attestationDirect = 3
	timeoutMs         = 120000
)

type windowsBackend struct{}

func (windowsBackend) Name() string {
	if err := modWebAuthn.Load(); err != nil {
		return "Windows WebAuthn API (not available)"
	}
	v, _, _ := procAPIVersion.Call()
	return fmt.Sprintf("Windows WebAuthn API (webauthn.dll, API version %d)", v)
}

func credList(ids [][]byte, pkType *uint16) ([]waCredential, waCredentials) {
	creds := make([]waCredential, 0, len(ids))
	for _, id := range ids {
		if len(id) == 0 {
			continue
		}
		creds = append(creds, waCredential{Version: 1, CbID: uint32(len(id)), PbID: &id[0], Type: pkType})
	}
	l := waCredentials{Count: uint32(len(creds))}
	if len(creds) > 0 {
		l.Creds = &creds[0]
	}
	return creds, l
}

func (windowsBackend) Assert(rpID string, cdj []byte, allow [][]byte) (*Assertion, error) {
	if err := modWebAuthn.Load(); err != nil {
		return nil, fmt.Errorf("webauthn.dll not available: %w", err)
	}
	rp, _ := syscall.UTF16PtrFromString(rpID)
	hashAlg, _ := syscall.UTF16PtrFromString("SHA-256")
	pkType, _ := syscall.UTF16PtrFromString("public-key")
	cd := &waClientData{Version: 1, CbJSON: uint32(len(cdj)), PbJSON: &cdj[0], HashAlgID: hashAlg}
	creds, list := credList(allow, pkType)
	opts := &waGetAssertionOptions{Version: 1, TimeoutMs: timeoutMs, CredList: list, Attachment: attachmentAny, UV: uvRequired}
	hwnd, _, _ := procForeground.Call()
	var out *waAssertion
	hr, _, _ := procGetAssertion.Call(hwnd, uintptr(unsafe.Pointer(rp)), uintptr(unsafe.Pointer(cd)), uintptr(unsafe.Pointer(opts)),
		uintptr(unsafe.Pointer(&out)))
	runtime.KeepAlive(cd)
	runtime.KeepAlive(creds)
	runtime.KeepAlive(opts)
	runtime.KeepAlive(cdj)
	runtime.KeepAlive(allow)
	if hr != 0 {
		return nil, fmt.Errorf("WebAuthNAuthenticatorGetAssertion failed: HRESULT 0x%08x", uint32(hr))
	}
	if out == nil {
		return nil, errors.New("no assertion returned")
	}
	defer procFreeAssertion.Call(uintptr(unsafe.Pointer(out)))
	a := &Assertion{
		AuthenticatorData: append([]byte(nil), unsafe.Slice(out.PbAuthData, out.CbAuthData)...),
		Signature:         append([]byte(nil), unsafe.Slice(out.PbSig, out.CbSig)...),
		CredentialID:      append([]byte(nil), unsafe.Slice(out.Credential.PbID, out.Credential.CbID)...),
	}
	if out.CbUserID > 0 && out.PbUserID != nil {
		a.UserHandle = append([]byte(nil), unsafe.Slice(out.PbUserID, out.CbUserID)...)
	}
	return a, nil
}

func (windowsBackend) Create(rpID, rpName string, user User, cdj []byte, algs []int, exclude [][]byte) (*Attestation, error) {
	if err := modWebAuthn.Load(); err != nil {
		return nil, fmt.Errorf("webauthn.dll not available: %w", err)
	}
	if len(user.ID) == 0 || len(algs) == 0 {
		return nil, errors.New("user ID and algorithms are required")
	}
	u16 := func(s string) *uint16 { p, _ := syscall.UTF16PtrFromString(s); return p }
	pkType := u16("public-key")
	rp := &waRPEntity{Version: 1, ID: u16(rpID), Name: u16(rpName)}
	ue := &waUserEntity{Version: 1, CbID: uint32(len(user.ID)), PbID: &user.ID[0], Name: u16(user.Name), DisplayName: u16(user.DisplayName)}
	params := make([]waCoseParam, len(algs))
	for i, a := range algs {
		params[i] = waCoseParam{Version: 1, Type: pkType, Alg: int32(a)}
	}
	ps := &waCoseParams{Count: uint32(len(params)), Params: &params[0]}
	cd := &waClientData{Version: 1, CbJSON: uint32(len(cdj)), PbJSON: &cdj[0], HashAlgID: u16("SHA-256")}
	creds, list := credList(exclude, pkType)
	opts := &waMakeCredentialOptions{Version: 1, TimeoutMs: timeoutMs, ExcludeList: list, Attachment: attachmentAny,
		RequireResidentKey: 0, UV: uvRequired, AttestationConveyed: attestationDirect}
	hwnd, _, _ := procForeground.Call()
	var out *waAttestation
	hr, _, _ := procMakeCredential.Call(hwnd, uintptr(unsafe.Pointer(rp)), uintptr(unsafe.Pointer(ue)), uintptr(unsafe.Pointer(ps)),
		uintptr(unsafe.Pointer(cd)), uintptr(unsafe.Pointer(opts)), uintptr(unsafe.Pointer(&out)))
	runtime.KeepAlive(rp)
	runtime.KeepAlive(ue)
	runtime.KeepAlive(params)
	runtime.KeepAlive(ps)
	runtime.KeepAlive(cd)
	runtime.KeepAlive(creds)
	runtime.KeepAlive(opts)
	runtime.KeepAlive(cdj)
	runtime.KeepAlive(user.ID)
	if hr != 0 {
		return nil, fmt.Errorf("WebAuthNAuthenticatorMakeCredential failed: HRESULT 0x%08x", uint32(hr))
	}
	if out == nil {
		return nil, errors.New("no attestation returned")
	}
	defer procFreeAttest.Call(uintptr(unsafe.Pointer(out)))
	if out.CbAttestationObj == 0 || out.CbCredentialID == 0 {
		return nil, errors.New("webauthn.dll returned no attestation object or credential ID")
	}
	return &Attestation{
		AttestationObject: append([]byte(nil), unsafe.Slice(out.PbAttestationObj, out.CbAttestationObj)...),
		CredentialID:      append([]byte(nil), unsafe.Slice(out.PbCredentialID, out.CbCredentialID)...),
	}, nil
}
