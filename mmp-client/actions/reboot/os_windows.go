// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build windows

package reboot

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	advapi32               = windows.NewLazySystemDLL("advapi32.dll")
	procInitiateShutdownW  = advapi32.NewProc("InitiateShutdownW")
	procAbortSystemShutdow = advapi32.NewProc("AbortSystemShutdownW")
)

// Windows restarts with InitiateShutdownW (LLD Client 8.8): SHUTDOWN_RESTART, the message and the grace period
// shown to logged-in users, reason SHTDN_REASON_MAJOR_SOFTWARE | SHTDN_REASON_FLAG_PLANNED. The executor
// (LocalSystem) enables SeShutdownPrivilege first.
type Windows struct{}

const (
	shutdownForceOthers = 0x1
	shutdownRestart     = 0x4
	reasonMajorSoftware = 0x00030000
	reasonFlagPlanned   = 0x80000000
)

func enableShutdownPrivilege() error {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		return err
	}
	defer tok.Close()
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr("SeShutdownPrivilege"), &luid); err != nil {
		return err
	}
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	return windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil)
}

func (Windows) Reboot(warnS int64, message string) error {
	if err := enableShutdownPrivilege(); err != nil {
		return fmt.Errorf("SeShutdownPrivilege: %w", err)
	}
	msg, _ := windows.UTF16PtrFromString(message)
	r, _, _ := procInitiateShutdownW.Call(0, uintptr(unsafe.Pointer(msg)), uintptr(uint32(warnS)),
		shutdownRestart|shutdownForceOthers, reasonMajorSoftware|reasonFlagPlanned)
	if r != 0 {
		return fmt.Errorf("InitiateShutdownW: %w", windows.Errno(r))
	}
	return nil
}

func (Windows) Cancel() error {
	if err := enableShutdownPrivilege(); err != nil {
		return err
	}
	r, _, err := procAbortSystemShutdow.Call(0)
	if r == 0 {
		return fmt.Errorf("AbortSystemShutdownW: %w", err)
	}
	return nil
}
