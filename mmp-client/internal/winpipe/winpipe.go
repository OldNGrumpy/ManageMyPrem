// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build windows

// Package winpipe is the named pipe transport of the Windows IPC (LLD Client 5.9, Common 11.1), on overlapped I/O
// from golang.org/x/sys/windows so reads and writes honour deadlines and Close unblocks them. It replaces
// github.com/Microsoft/go-winio, which the LLD names but this build doesn't need for one byte-mode pipe.
package winpipe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	pipeRejectRemoteClients = 0x00000008
	bufSize                 = 64 << 10
)

var (
	kernel32                        = windows.NewLazySystemDLL("kernel32.dll")
	procGetNamedPipeClientProcessId = kernel32.NewProc("GetNamedPipeClientProcessId")
	procWaitNamedPipeW              = kernel32.NewProc("WaitNamedPipeW")
)

// Transient reports whether a dial or I/O error can pass by itself (N358): no listening instance yet
// (ERROR_FILE_NOT_FOUND), every instance busy (ERROR_PIPE_BUSY), or the server end closed or closing (ERROR_NO_DATA
// "The pipe is being closed", ERROR_PIPE_NOT_CONNECTED, ERROR_BROKEN_PIPE). An owner or caller check failure isn't.
func Transient(err error) bool {
	for _, e := range []error{windows.ERROR_FILE_NOT_FOUND, windows.ERROR_PIPE_BUSY, windows.ERROR_NO_DATA,
		windows.ERROR_PIPE_NOT_CONNECTED, windows.ERROR_BROKEN_PIPE} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// Conn is one end of a pipe instance.
type Conn struct {
	h      windows.Handle
	mu     sync.Mutex
	closed bool
	rd, wd time.Time
	// rbuf and wbuf are the I/O buffers the kernel reads into and writes from (N358): on the heap, never a caller's
	// slice, which may be on a goroutine stack that moves while the overlapped I/O is pending.
	rbuf, wbuf []byte
}

// heapOverlapped returns an OVERLAPPED on the Go heap (N358). The kernel writes the result into it after
// ReadFile/WriteFile/ConnectNamedPipe return; if it were on the goroutine's stack, a stack growth would move it and
// the result would land in the old copy: a read that seemed to finish with 0 bytes (EOF), or
// ERROR_IO_INCOMPLETE ("Overlapped I/O event is not in a signaled state") after the event was signaled.
func heapOverlapped(ev windows.Handle) *windows.Overlapped {
	o := new(windows.Overlapped)
	o.HEvent = ev
	ovSink.Store(o) // makes o escape: heap-allocated
	return o
}

var ovSink atomic.Pointer[windows.Overlapped]

func (c *Conn) SetReadDeadline(t time.Time) error  { c.mu.Lock(); c.rd = t; c.mu.Unlock(); return nil }
func (c *Conn) SetWriteDeadline(t time.Time) error { c.mu.Lock(); c.wd = t; c.mu.Unlock(); return nil }
func (c *Conn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.rd, c.wd = t, t
	c.mu.Unlock()
	return nil
}

// Handle is the pipe handle (for the owner and client checks).
func (c *Conn) Handle() windows.Handle { return c.h }

func (c *Conn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	if c.rbuf == nil {
		c.rbuf = make([]byte, bufSize)
	}
	m := min(len(b), len(c.rbuf))
	n, err := c.do(false, c.rbuf[:m])
	copy(b, c.rbuf[:n])
	if err == windows.ERROR_BROKEN_PIPE || err == windows.ERROR_PIPE_NOT_CONNECTED || err == windows.ERROR_NO_DATA {
		return n, io.EOF
	}
	if err == nil && n == 0 {
		return 0, io.EOF
	}
	return n, err
}

func (c *Conn) Write(b []byte) (int, error) {
	if c.wbuf == nil {
		c.wbuf = make([]byte, bufSize)
	}
	total := 0
	for total < len(b) {
		m := copy(c.wbuf, b[total:])
		n, err := c.do(true, c.wbuf[:m])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// do issues one overlapped read or write and waits for it until the deadline.
func (c *Conn) do(write bool, b []byte) (int, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, os.ErrClosed
	}
	dl := c.rd
	if write {
		dl = c.wd
	}
	c.mu.Unlock()
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ev)
	ov := heapOverlapped(ev)
	var n uint32
	// The byte count comes from GetOverlappedResult only (Microsoft: NULL for lpNumberOfBytes with an OVERLAPPED).
	if write {
		err = windows.WriteFile(c.h, b, nil, ov)
	} else {
		err = windows.ReadFile(c.h, b, nil, ov)
	}
	if err == windows.ERROR_IO_PENDING {
		ms := uint32(windows.INFINITE)
		if !dl.IsZero() {
			d := time.Until(dl)
			if d <= 0 {
				d = time.Millisecond
			}
			ms = uint32(d / time.Millisecond)
		}
		r, werr := windows.WaitForSingleObject(ev, ms)
		if r != windows.WAIT_OBJECT_0 && r != uint32(windows.WAIT_TIMEOUT) {
			windows.CancelIoEx(c.h, ov)
			windows.GetOverlappedResult(c.h, ov, &n, true)
			runtime.KeepAlive(b)
			return int(n), fmt.Errorf("winpipe: wait %#x: %v", r, werr)
		}
		if r == uint32(windows.WAIT_TIMEOUT) {
			windows.CancelIoEx(c.h, ov)
			windows.GetOverlappedResult(c.h, ov, &n, true)
			runtime.KeepAlive(b)
			return int(n), os.ErrDeadlineExceeded
		}
		err = windows.GetOverlappedResult(c.h, ov, &n, true)
	} else if err == nil {
		err = windows.GetOverlappedResult(c.h, ov, &n, true) // completed at once

	}
	runtime.KeepAlive(b)
	runtime.KeepAlive(ov)
	return int(n), err
}

// Close cancels pending I/O and closes the handle.
func (c *Conn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	windows.CancelIoEx(c.h, nil)
	windows.DisconnectNamedPipe(c.h)
	return windows.CloseHandle(c.h)
}

// ClientPID is the process ID of the client of a server-side instance (GetNamedPipeClientProcessId).
func (c *Conn) ClientPID() (uint32, error) {
	var pid uint32
	r, _, e := procGetNamedPipeClientProcessId.Call(uintptr(c.h), uintptr(unsafe.Pointer(&pid)))
	if r == 0 {
		return 0, e
	}
	return pid, nil
}

// Listener creates server instances of one pipe name.
type Listener struct {
	Name  string
	sa    *windows.SecurityAttributes
	first bool
}

// Listen prepares a listener whose instances carry the security descriptor sddl. The first instance is created
// with FILE_FLAG_FIRST_PIPE_INSTANCE (squatting check, LLD Client 5.9): if another process holds the name, Accept
// fails.
func Listen(name, sddl string) (*Listener, error) {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, fmt.Errorf("winpipe: security descriptor: %w", err)
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	return &Listener{Name: name, sa: sa, first: true}, nil
}

// Create makes the next instance (at most maxInstances exist at once). The first call creates the pipe with
// FILE_FLAG_FIRST_PIPE_INSTANCE; ERROR_INVALID_OWNER means Windows refused the descriptor's owner.
func (l *Listener) Create(maxInstances uint32) (windows.Handle, error) {
	flags := uint32(windows.PIPE_ACCESS_DUPLEX | windows.FILE_FLAG_OVERLAPPED)
	if l.first {
		flags |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
	}
	mode := uint32(windows.PIPE_TYPE_BYTE | windows.PIPE_READMODE_BYTE | windows.PIPE_WAIT | pipeRejectRemoteClients)
	h, err := windows.CreateNamedPipe(windows.StringToUTF16Ptr(l.Name), flags, mode, maxInstances, bufSize, bufSize, 0, l.sa)
	if err != nil {
		return 0, err
	}
	l.first = false
	return h, nil
}

// Accept waits for a client on instance h until ctx ends.
func Accept(ctx context.Context, h windows.Handle) (*Conn, error) {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(ev)
	ov := heapOverlapped(ev)
	err = windows.ConnectNamedPipe(h, ov)
	switch err {
	case nil, windows.ERROR_PIPE_CONNECTED:
		return &Conn{h: h}, nil
	case windows.ERROR_IO_PENDING:
	default:
		return nil, err
	}
	for {
		r, werr := windows.WaitForSingleObject(ev, 500)
		if r != windows.WAIT_OBJECT_0 && r != uint32(windows.WAIT_TIMEOUT) {
			windows.CancelIoEx(h, ov)
			var n uint32
			windows.GetOverlappedResult(h, ov, &n, true)
			runtime.KeepAlive(ov)
			return nil, fmt.Errorf("winpipe: accept wait %#x: %v", r, werr)
		}
		if r == windows.WAIT_OBJECT_0 {
			// N358: wait for the result. With bWait false, GetOverlappedResult answered ERROR_IO_INCOMPLETE ("Overlapped
			// I/O event is not in a signaled state") for a client that connected while the instance was set up, and
			// the instance was closed under it ("The pipe is being closed" at the agent).
			var n uint32
			err := windows.GetOverlappedResult(h, ov, &n, true)
			runtime.KeepAlive(ov)
			if err != nil && err != windows.ERROR_PIPE_CONNECTED {
				return nil, err
			}
			return &Conn{h: h}, nil
		}
		if ctx.Err() != nil {
			windows.CancelIoEx(h, ov)
			var n uint32
			windows.GetOverlappedResult(h, ov, &n, true)
			runtime.KeepAlive(ov)
			return nil, ctx.Err()
		}
	}
}

// Dial opens the client end with identification-level impersonation only (the server can't act as the caller).
func Dial(name string, timeout time.Duration) (*Conn, error) {
	deadline := time.Now().Add(timeout)
	p := windows.StringToUTF16Ptr(name)
	for {
		h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
		if err == nil {
			return &Conn{h: h}, nil
		}
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) || time.Now().After(deadline) {
			return nil, err
		}
		// Every instance is busy: wait (at most 1 s at a time) for one to be free (WaitNamedPipe).
		if r, _, _ := procWaitNamedPipeW.Call(uintptr(unsafe.Pointer(p)), 1000); r == 0 {
			time.Sleep(100 * time.Millisecond)
		}
	}
}

// Owner is the owner SID of the pipe object (GetSecurityInfo, SE_KERNEL_OBJECT).
func Owner(h windows.Handle) (string, error) {
	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return "", err
	}
	o, _, err := sd.Owner()
	if err != nil || o == nil {
		return "", fmt.Errorf("winpipe: no owner: %v", err)
	}
	return o.String(), nil
}

// ProcessUser is the token user SID of process pid (the executor's caller check, W3).
func ProcessUser(pid uint32) (string, error) {
	p, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", fmt.Errorf("OpenProcess: %w", err)
	}
	defer windows.CloseHandle(p)
	var t windows.Token
	if err := windows.OpenProcessToken(p, windows.TOKEN_QUERY, &t); err != nil {
		return "", fmt.Errorf("OpenProcessToken: %w", err)
	}
	defer t.Close()
	u, err := t.GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}

// ServiceSID is the SID of NT SERVICE\<name> (LookupAccountName; equals S-1-5-80- + SHA-1 of the upper-case name).
func ServiceSID(name string) (string, error) {
	sid, _, _, err := windows.LookupSID("", `NT SERVICE\`+name)
	if err != nil {
		return "", fmt.Errorf("lookup NT SERVICE\\%s: %w", name, err)
	}
	return sid.String(), nil
}
