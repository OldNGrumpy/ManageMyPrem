// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package ipcsrv is the executor's IPC server (LLD Client 5.9, Common 11.1). Linux: a filesystem Unix socket, the
// caller checked with SO_PEERCRED against the mmp-agent UID. Windows: the named pipe \\.\pipe\mmp-executor, owned
// by the MMPExecutor service SID, the caller's token user checked against the MMPAgent service SID. Both: at most 2
// connections, requests handled one at a time, 30 s per request read and idle connections closed after 10 min. A
// caller that fails the check is closed without a response and logged, and STATUS carries W_IPC_REJECTED.
package ipcsrv

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"sync"
	"time"

	"mmp/common/ipc"
)

// Handler answers one op; the returned value becomes the response body.
type Handler func(ctx context.Context, op string, body json.RawMessage) (any, error)

// OpError is an op failure reported as {ok: false, error}.
type OpError struct{ Code string }

func (e *OpError) Error() string { return e.Code }

// Server is the IPC server.
type Server struct {
	Path     string
	AgentUID int // Linux: the only UID allowed to connect
	GID      int // Linux: group of the socket (mmp-agent); -1 keeps the default
	// Windows: the service SIDs of NT SERVICE\MMPAgent (the only caller) and NT SERVICE\MMPExecutor (pipe owner).
	AgentSID, ExecutorSID string
	// PipeOwner, if set, is told whether the pipe was created with the executor's service SID as owner (6.4
	// pipe_owner, Windows).
	PipeOwner func(ok bool)
	Handle    Handler
	Rejected  func() // called after a rejected caller (W_IPC_REJECTED)
	Log       *log.Logger

	mu    sync.Mutex // one request at a time across connections
	conns chan struct{}
}

// Conn is one accepted connection: a Unix socket or a named pipe instance.
type Conn interface {
	io.ReadWriteCloser
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
}

func (s *Server) serveConn(ctx context.Context, c Conn) {
	defer c.Close()
	for {
		c.SetReadDeadline(time.Now().Add(10 * time.Minute))
		var req ipc.Request
		if err := ipc.ReadFrame(c, &req); err != nil {
			if !errors.Is(err, os.ErrDeadlineExceeded) && !errors.Is(err, io.EOF) && err.Error() != "EOF" {
				s.Log.Printf("ipc: %v", err)
			}
			return
		}
		s.mu.Lock()
		body, err := s.Handle(ctx, req.Op, req.Body)
		s.mu.Unlock()
		resp := ipc.Response{ID: req.ID, OK: err == nil}
		if err != nil {
			var oe *OpError
			if errors.As(err, &oe) {
				resp.Error = oe.Code
			} else {
				s.Log.Printf("ipc: %s: %v", req.Op, err)
				resp.Error = "E_INTERNAL"
			}
			body = map[string]any{}
		}
		if b, ok := body.([]byte); ok {
			resp.Body = b
		} else {
			resp.Body, _ = json.Marshal(body)
		}
		c.SetWriteDeadline(time.Now().Add(30 * time.Second))
		if err := ipc.WriteFrame(c, resp); err != nil {
			return
		}
	}
}
