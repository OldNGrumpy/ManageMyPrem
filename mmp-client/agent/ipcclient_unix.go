// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows

package agent

import (
	"errors"
	"fmt"
	"net"
	"syscall"

	"mmp/client/executor/ipcsrv"
)

func (c *IPC) dial() error {
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: c.Path, Net: "unix"})
	if err != nil {
		return err
	}
	uid, _, err := ipcsrv.PeerCred(conn)
	if err != nil || uid != c.ExecutorUID {
		conn.Close()
		return fmt.Errorf("ipc: socket peer uid %d is not the executor's (%v)", uid, err)
	}
	c.conn = conn
	return nil
}

// transient: the socket isn't there yet, or nobody accepts on it (the executor restarting), or it closed (N358).
func transient(err error) bool {
	return errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EAGAIN) ||
		errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET)
}
