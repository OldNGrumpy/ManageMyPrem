// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build windows

package agent

import (
	"fmt"
	"strings"
	"time"

	"mmp/client/internal/winpipe"
)

// dial opens the pipe and checks the server (LLD Client 5.9, W2): the pipe object's owner must be the MMPExecutor
// service SID, which no other process can set (ERROR_INVALID_OWNER).
func (c *IPC) dial() error {
	conn, err := winpipe.Dial(c.Path, 5*time.Second)
	if err != nil {
		return err
	}
	owner, err := winpipe.Owner(conn.Handle())
	if err != nil || !strings.EqualFold(owner, c.ExecutorSID) {
		conn.Close()
		return fmt.Errorf("ipc: pipe owner %s is not the executor's service SID %s (%v)", owner, c.ExecutorSID, err)
	}
	c.conn = conn
	return nil
}

func transient(err error) bool { return winpipe.Transient(err) }
