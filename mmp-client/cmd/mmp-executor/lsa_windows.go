// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build windows

package main

import (
	"flag"
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	advapi32                   = windows.NewLazySystemDLL("advapi32.dll")
	procLsaOpenPolicy          = advapi32.NewProc("LsaOpenPolicy")
	procLsaAddAccountRights    = advapi32.NewProc("LsaAddAccountRights")
	procLsaRemoveAccountRights = advapi32.NewProc("LsaRemoveAccountRights")
	procLsaClose               = advapi32.NewProc("LsaClose")
	procLsaNtStatusToWinError  = advapi32.NewProc("LsaNtStatusToWinError")
)

type multi []string

func (m *multi) String() string     { return fmt.Sprint(*m) }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

// lsaRights grants or revokes account rights (LsaAddAccountRights / LsaRemoveAccountRights) for the installer: mmp-ro
// gets SeBatchLogonRight and is denied interactive and RDP logon (LLD Client 2.2, R157).
func lsaRights(args []string) {
	fs := flag.NewFlagSet("lsa-rights", flag.ExitOnError)
	account := fs.String("account", "mmp-ro", "local account")
	var grant multi
	fs.Var(&grant, "grant", "right to grant, e.g. SeBatchLogonRight (repeat)")
	revokeAll := fs.Bool("revoke-all", false, "remove every right of the account (uninstall)")
	fs.Parse(args)
	sid, _, _, err := windows.LookupSID("", *account)
	if err != nil {
		fmt.Fprintln(os.Stderr, "mmp-executor: account:", err)
		os.Exit(1)
	}
	var attrs [48]byte // LSA_OBJECT_ATTRIBUTES, zeroed except Length
	*(*uint32)(unsafe.Pointer(&attrs[0])) = uint32(len(attrs))
	var pol windows.Handle
	const policyAll = 0x00000F0FFF
	if r, _, _ := procLsaOpenPolicy.Call(0, uintptr(unsafe.Pointer(&attrs[0])), policyAll, uintptr(unsafe.Pointer(&pol))); r != 0 {
		die("LsaOpenPolicy", r)
	}
	defer procLsaClose.Call(uintptr(pol))
	if *revokeAll {
		const fileNotFound = 0xC0000034 // STATUS_OBJECT_NAME_NOT_FOUND: no rights left
		if r, _, _ := procLsaRemoveAccountRights.Call(uintptr(pol), uintptr(unsafe.Pointer(sid)), 1, 0, 0); r != 0 && uint32(r) != fileNotFound {
			die("LsaRemoveAccountRights", r)
		}
		fmt.Printf("all rights of %s removed\n", *account)
		return
	}
	for _, g := range grant {
		u := windows.StringToUTF16(g)
		right := struct {
			Length, MaximumLength uint16
			Buffer                *uint16
		}{uint16(2 * (len(u) - 1)), uint16(2 * len(u)), &u[0]}
		if r, _, _ := procLsaAddAccountRights.Call(uintptr(pol), uintptr(unsafe.Pointer(sid)), uintptr(unsafe.Pointer(&right)), 1); r != 0 {
			die("LsaAddAccountRights "+g, r)
		}
		fmt.Printf("%s granted to %s\n", g, *account)
	}
}

func die(op string, status uintptr) {
	r, _, _ := procLsaNtStatusToWinError.Call(status)
	fmt.Fprintf(os.Stderr, "mmp-executor: %s: NTSTATUS 0x%08x (%v)\n", op, uint32(status), windows.Errno(r))
	os.Exit(1)
}
