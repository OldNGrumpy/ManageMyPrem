// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows

package ipcsrv

import (
	"context"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// Serve listens until ctx ends.
func (s *Server) Serve(ctx context.Context) error {
	os.Remove(s.Path)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: s.Path, Net: "unix"})
	if err != nil {
		return err
	}
	ln.SetUnlinkOnClose(true)
	if err := os.Chmod(s.Path, 0o660); err != nil {
		ln.Close()
		return err
	}
	if s.GID >= 0 {
		if err := os.Chown(s.Path, 0, s.GID); err != nil && os.Geteuid() == 0 {
			ln.Close()
			return err
		}
	}
	s.conns = make(chan struct{}, 2)
	go func() { <-ctx.Done(); ln.Close() }()
	for {
		c, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		uid, pid, err := PeerCred(c)
		if err != nil || uid != s.AgentUID {
			s.Log.Printf("ipc: rejected caller pid %d uid %d (%v)", pid, uid, err)
			c.Close()
			if s.Rejected != nil {
				s.Rejected()
			}
			continue
		}
		select {
		case s.conns <- struct{}{}:
		default:
			s.Log.Printf("ipc: more than 2 connections, closing pid %d", pid)
			c.Close()
			continue
		}
		go func() {
			defer func() { <-s.conns }()
			s.serveConn(ctx, c)
		}()
	}
}

// PeerCred returns the peer's UID and PID (SO_PEERCRED).
func PeerCred(c *net.UnixConn) (int, int, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return -1, -1, err
	}
	var cred *unix.Ucred
	var cerr error
	err = raw.Control(func(fd uintptr) { cred, cerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
	if err == nil {
		err = cerr
	}
	if err != nil {
		return -1, -1, err
	}
	return int(cred.Uid), int(cred.Pid), nil
}
