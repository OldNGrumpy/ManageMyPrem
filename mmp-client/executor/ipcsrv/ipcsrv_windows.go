// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build windows

package ipcsrv

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/sys/windows"

	"mmp/client/internal/winpipe"
)

// PipeName is the Windows IPC endpoint (Common 11.1).
const PipeName = `\\.\pipe\mmp-executor`

// SDDL is the pipe's security descriptor (LLD Client 5.9): owner the executor's service SID, SYSTEM full control,
// the agent's service SID read/write, nothing else.
func SDDL(executorSID, agentSID string) string {
	return fmt.Sprintf("O:%sD:P(A;;GA;;;SY)(A;;GRGW;;;%s)", executorSID, agentSID)
}

// maxInstances bounds the pipe instances (connections plus the one listening). The agent uses one connection; the
// rest is room for a restarting agent whose old connection is still being torn down.
const maxInstances = 8

// Serve listens on the pipe until ctx ends. The first instance uses FILE_FLAG_FIRST_PIPE_INSTANCE; if the name is
// held by another process, or Windows refuses the owner, Serve fails and PipeOwner reports false.
//
// N358: an instance is always listening. The next instance is created as soon as one is accepted, before the caller
// check and before it is served, so a reconnecting agent never finds the name gone (ERROR_FILE_NOT_FOUND) while its
// old connection closes; an accept that fails is replaced at once.
func (s *Server) Serve(ctx context.Context) error {
	name := s.Path
	if name == "" {
		name = PipeName
	}
	ln, err := winpipe.Listen(name, SDDL(s.ExecutorSID, s.AgentSID))
	if err != nil {
		return err
	}
	h, err := ln.Create(maxInstances)
	if s.PipeOwner != nil {
		s.PipeOwner(err == nil)
	}
	if errors.Is(err, windows.ERROR_INVALID_OWNER) {
		return fmt.Errorf("ipc: Windows refused the executor service SID as pipe owner: %w", err)
	}
	if err != nil {
		return fmt.Errorf("ipc: create %s (held by another process?): %w", name, err)
	}
	freed := make(chan struct{}, maxInstances)
	// next creates the following listening instance; at maxInstances it waits for a connection to end.
	next := func() (windows.Handle, bool) {
		logged := false
		for {
			h, err := ln.Create(maxInstances)
			if err == nil {
				return h, true
			}
			if !logged {
				s.Log.Printf("ipc: next pipe instance: %v (waiting for a connection to end)", err)
				logged = true
			}
			select {
			case <-freed:
			case <-time.After(time.Second):
			case <-ctx.Done():
				return 0, false
			}
		}
	}
	for {
		c, err := winpipe.Accept(ctx, h)
		if err != nil {
			windows.CloseHandle(h)
			if ctx.Err() != nil {
				return nil
			}
			s.Log.Printf("ipc: accept: %v", err)
			var ok bool
			if h, ok = next(); !ok {
				return nil
			}
			continue
		}
		var ok bool
		if h, ok = next(); !ok {
			c.Close()
			return nil
		}
		go func(c *winpipe.Conn) {
			defer func() {
				select {
				case freed <- struct{}{}:
				default:
				}
			}()
			pid, perr := c.ClientPID()
			user := ""
			if perr == nil {
				user, perr = winpipe.ProcessUser(pid)
			}
			if perr != nil || !strings.EqualFold(user, s.AgentSID) {
				s.Log.Printf("ipc: rejected caller pid %d user %s (%v)", pid, user, perr)
				c.Close()
				if s.Rejected != nil {
					s.Rejected()
				}
				return
			}
			s.serveConn(ctx, c)
		}(c)
	}
}
