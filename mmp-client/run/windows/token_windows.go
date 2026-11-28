// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build windows

package winrun

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"mmp/client/run/winspec"
)

var (
	secur32                            = windows.NewLazySystemDLL("secur32.dll")
	procLsaRegisterLogonProcess        = secur32.NewProc("LsaRegisterLogonProcess")
	procLsaLookupAuthenticationPackage = secur32.NewProc("LsaLookupAuthenticationPackage")
	procLsaLogonUser                   = secur32.NewProc("LsaLogonUser")
	procLsaFreeReturnBuffer            = secur32.NewProc("LsaFreeReturnBuffer")
	procLsaDeregisterLogonProcess      = secur32.NewProc("LsaDeregisterLogonProcess")
	advapi32                           = windows.NewLazySystemDLL("advapi32.dll")
	procLsaNtStatusToWinError          = advapi32.NewProc("LsaNtStatusToWinError")
	procAllocateLocallyUniqueId        = advapi32.NewProc("AllocateLocallyUniqueId")
)

const (
	logonTypeBatch = 4
	msv1_0S4ULogon = 12
	lowIntegrity   = "S-1-16-4096"
	adminsSID      = "S-1-5-32-544"
)

type lsaString struct {
	Length        uint16
	MaximumLength uint16
	Buffer        *byte
}

func newLsaString(s string) (lsaString, []byte) {
	b := append([]byte(s), 0)
	return lsaString{Length: uint16(len(s)), MaximumLength: uint16(len(b)), Buffer: &b[0]}, b
}

type tokenSource struct {
	SourceName       [8]byte
	SourceIdentifier windows.LUID
}

func ntErr(status uintptr) error {
	r, _, _ := procLsaNtStatusToWinError.Call(status)
	return fmt.Errorf("NTSTATUS 0x%08x (%v)", uint32(status), syscall.Errno(r))
}

// EnablePrivilege enables a privilege in the current process token (SeTcbPrivilege for S4U, SeRestorePrivilege to
// set a file owner).
func EnablePrivilege(name string) error {
	var t windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &t); err != nil {
		return err
	}
	defer t.Close()
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr(name), &luid); err != nil {
		return err
	}
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	return windows.AdjustTokenPrivileges(t, false, &tp, 0, nil, nil)
}

// s4uLogon is a new S4U logon of type batch for a local account, without a password (LsaLogonUser with
// MSV1_0_S4U_LOGON, called as SYSTEM; LLD Client 2.2, R157). Every call is a new logon with its own logon SID.
func s4uLogon(user, domain string) (windows.Token, error) {
	if err := EnablePrivilege("SeTcbPrivilege"); err != nil {
		return 0, fmt.Errorf("enable SeTcbPrivilege: %w", err)
	}
	name, nb := newLsaString("MMP")
	var lsa windows.Handle
	var mode uint32
	if r, _, _ := procLsaRegisterLogonProcess.Call(uintptr(unsafe.Pointer(&name)), uintptr(unsafe.Pointer(&lsa)), uintptr(unsafe.Pointer(&mode))); r != 0 {
		return 0, fmt.Errorf("LsaRegisterLogonProcess: %w", ntErr(r))
	}
	defer procLsaDeregisterLogonProcess.Call(uintptr(lsa))
	pkgName, pb := newLsaString("MICROSOFT_AUTHENTICATION_PACKAGE_V1_0")
	var pkg uint32
	if r, _, _ := procLsaLookupAuthenticationPackage.Call(uintptr(lsa), uintptr(unsafe.Pointer(&pkgName)), uintptr(unsafe.Pointer(&pkg))); r != 0 {
		return 0, fmt.Errorf("LsaLookupAuthenticationPackage: %w", ntErr(r))
	}
	// MSV1_0_S4U_LOGON: MessageType(4) Flags(4) UNICODE_STRING upn(16) UNICODE_STRING domain(16) = 40 bytes on amd64
	// and arm64, followed by the two strings; the buffers are absolute pointers into this allocation.
	u := windows.StringToUTF16(user)
	d := windows.StringToUTF16(domain)
	uBytes, dBytes := 2*(len(u)-1), 2*(len(d)-1)
	buf := make([]byte, 40+uBytes+dBytes+4)
	base := uintptr(unsafe.Pointer(&buf[0]))
	*(*uint32)(unsafe.Pointer(&buf[0])) = msv1_0S4ULogon
	copy(buf[40:], unsafe.Slice((*byte)(unsafe.Pointer(&u[0])), uBytes))
	copy(buf[40+uBytes:], unsafe.Slice((*byte)(unsafe.Pointer(&d[0])), dBytes))
	*(*uint16)(unsafe.Pointer(&buf[8])) = uint16(uBytes)
	*(*uint16)(unsafe.Pointer(&buf[10])) = uint16(uBytes)
	*(*uintptr)(unsafe.Pointer(&buf[16])) = base + 40
	*(*uint16)(unsafe.Pointer(&buf[24])) = uint16(dBytes)
	*(*uint16)(unsafe.Pointer(&buf[26])) = uint16(dBytes)
	*(*uintptr)(unsafe.Pointer(&buf[32])) = base + 40 + uintptr(uBytes)
	var src tokenSource
	copy(src.SourceName[:], "MMP     ")
	procAllocateLocallyUniqueId.Call(uintptr(unsafe.Pointer(&src.SourceIdentifier)))
	origin, ob := newLsaString("MMP")
	var profile uintptr
	var profileLen uint32
	var logonID windows.LUID
	var token windows.Handle
	var quotas [64]byte
	var sub int32
	r, _, _ := procLsaLogonUser.Call(uintptr(lsa), uintptr(unsafe.Pointer(&origin)), logonTypeBatch, uintptr(pkg),
		base, uintptr(len(buf)), 0, uintptr(unsafe.Pointer(&src)),
		uintptr(unsafe.Pointer(&profile)), uintptr(unsafe.Pointer(&profileLen)), uintptr(unsafe.Pointer(&logonID)),
		uintptr(unsafe.Pointer(&token)), uintptr(unsafe.Pointer(&quotas[0])), uintptr(unsafe.Pointer(&sub)))
	runtime.KeepAlive(buf)
	runtime.KeepAlive(u)
	runtime.KeepAlive(d)
	runtime.KeepAlive(nb)
	runtime.KeepAlive(pb)
	runtime.KeepAlive(ob)
	if profile != 0 {
		procLsaFreeReturnBuffer.Call(profile)
	}
	if r != 0 {
		return 0, fmt.Errorf("LsaLogonUser (batch): %w, substatus 0x%08x", ntErr(r), uint32(sub))
	}
	defer windows.CloseHandle(token)
	var primary windows.Token
	if err := windows.DuplicateTokenEx(windows.Token(token), windows.MAXIMUM_ALLOWED, nil, windows.SecurityImpersonation, windows.TokenPrimary, &primary); err != nil {
		return 0, fmt.Errorf("DuplicateTokenEx: %w", err)
	}
	return primary, nil
}

// RunToken is an unprivileged run's token (6.2 step 1, R157): a new S4U batch logon of user, lowered to low
// integrity, with the default DACL limited to SYSTEM and this run's logon SID. It returns the token and the logon
// SID. The token must not be in the Administrators group.
func RunToken(user string) (windows.Token, string, error) {
	host, err := windows.ComputerName()
	if err != nil {
		return 0, "", err
	}
	t, err := s4uLogon(user, host)
	if err != nil {
		return 0, "", err
	}
	ok := false
	defer func() {
		if !ok {
			t.Close()
		}
	}()
	if admin, err := inGroup(t, adminsSID); err != nil || admin {
		return 0, "", fmt.Errorf("token of %s is in Administrators (or unreadable: %v)", user, err)
	}
	sid, err := windows.StringToSid(lowIntegrity)
	if err != nil {
		return 0, "", err
	}
	tml := windows.Tokenmandatorylabel{Label: windows.SIDAndAttributes{Sid: sid, Attributes: windows.SE_GROUP_INTEGRITY}}
	if err := windows.SetTokenInformation(t, windows.TokenIntegrityLevel, (*byte)(unsafe.Pointer(&tml)),
		uint32(unsafe.Sizeof(tml))+windows.GetLengthSid(sid)); err != nil {
		return 0, "", fmt.Errorf("lower to low integrity: %w", err)
	}
	logon, err := LogonSID(t)
	if err != nil {
		return 0, "", err
	}
	sd, err := windows.SecurityDescriptorFromString(winspec.DefaultDACL(logon))
	if err != nil {
		return 0, "", err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return 0, "", err
	}
	dd := struct{ DefaultDacl *windows.ACL }{acl}
	if err := windows.SetTokenInformation(t, windows.TokenDefaultDacl, (*byte)(unsafe.Pointer(&dd)), uint32(unsafe.Sizeof(dd))); err != nil {
		return 0, "", fmt.Errorf("default DACL: %w", err)
	}
	ok = true
	return t, logon, nil
}

// LogonSID is the token's logon SID (SE_GROUP_LOGON_ID).
func LogonSID(t windows.Token) (string, error) {
	g, err := t.GetTokenGroups()
	if err != nil {
		return "", err
	}
	for _, x := range g.AllGroups() {
		if x.Attributes&windows.SE_GROUP_LOGON_ID == windows.SE_GROUP_LOGON_ID {
			return x.Sid.String(), nil
		}
	}
	return "", fmt.Errorf("no logon SID in token")
}

// Integrity is the token's integrity level SID.
func Integrity(t windows.Token) (string, error) {
	n := uint32(0)
	windows.GetTokenInformation(t, windows.TokenIntegrityLevel, nil, 0, &n)
	if n == 0 {
		return "", fmt.Errorf("TokenIntegrityLevel: size 0")
	}
	b := make([]byte, n)
	if err := windows.GetTokenInformation(t, windows.TokenIntegrityLevel, &b[0], n, &n); err != nil {
		return "", err
	}
	return (*windows.Tokenmandatorylabel)(unsafe.Pointer(&b[0])).Label.Sid.String(), nil
}

func inGroup(t windows.Token, sid string) (bool, error) {
	g, err := t.GetTokenGroups()
	if err != nil {
		return false, err
	}
	for _, x := range g.AllGroups() {
		if x.Sid.String() == sid && x.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY == 0 {
			return true, nil
		}
	}
	return false, nil
}
