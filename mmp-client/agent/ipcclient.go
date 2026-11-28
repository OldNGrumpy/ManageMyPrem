// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package agent

import (
	"encoding/json"
	"errors"
	"io"
	"sync"
	"time"

	"mmp/common/ipc"
)

// IPC is the agent's connection to the executor (Common 11.1): it checks who is on the other end before sending
// anything. Linux: the socket's peer UID must be the executor's (root). Windows: the pipe's owner must be the
// MMPExecutor service SID.
type IPC struct {
	Path        string
	ExecutorUID int    // Linux
	ExecutorSID string // Windows

	// RetryFor bounds how long a call waits for the executor's endpoint when it is briefly missing, busy or
	// closing (N358); 0 means 30 s.
	RetryFor time.Duration

	mu       sync.Mutex
	conn     conn
	id       int64
	lastUsed time.Time
	dialFn   func() (conn, error) // tests; nil: the OS dial with its server check
	sleep    func(time.Duration)  // tests
}

// idleRedial is how long a connection may sit unused before a call opens a new one: the executor closes a
// connection after 10 minutes without a request (ipcsrv), and a write to it would fail.
const idleRedial = 9 * time.Minute

// connect opens a connection, retrying transient errors (endpoint missing, busy or closing: an executor between
// pipe instances or restarting) with backoff for up to RetryFor (N358). A failed server check isn't retried.
func (c *IPC) connect() error {
	retry := c.RetryFor
	if retry == 0 {
		retry = 30 * time.Second
	}
	sleep := c.sleep
	if sleep == nil {
		sleep = time.Sleep
	}
	deadline := time.Now().Add(retry)
	wait := 100 * time.Millisecond
	for {
		var err error
		if c.dialFn != nil {
			var cn conn
			if cn, err = c.dialFn(); err == nil {
				c.conn = cn
			}
		} else {
			err = c.dial()
		}
		if err == nil {
			c.lastUsed = time.Now()
			return nil
		}
		if !transient(err) || time.Now().After(deadline) {
			return err
		}
		sleep(wait)
		if wait < 2*time.Second {
			wait *= 2
		}
	}
}

// TransportError is a call that didn't get an answer from the executor (no connection, or the connection failed):
// unlike ErrOp, the executor never said no (N358).
type TransportError struct{ Err error }

func (e *TransportError) Error() string { return "ipc: executor not reachable: " + e.Err.Error() }
func (e *TransportError) Unwrap() error { return e.Err }

type conn interface {
	io.ReadWriteCloser
	SetDeadline(t time.Time) error
}

// ErrOp is an op the executor answered with ok: false.
type ErrOp struct{ Code string }

func (e *ErrOp) Error() string { return "ipc: " + e.Code }

// Call sends one request and decodes the response body into out.
func (c *IPC) Call(op string, body any, out any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	if c.conn != nil && time.Since(c.lastUsed) > idleRedial {
		c.reset()
	}
	// A request whose write fails never reached the executor: it is sent once more on a new connection (the
	// executor closed an idle or old one). A failed read is not retried: the executor may have run the op.
	for attempt := 0; ; attempt++ {
		if c.conn == nil {
			if err := c.connect(); err != nil {
				return &TransportError{err}
			}
		}
		c.id++
		c.lastUsed = time.Now()
		c.conn.SetDeadline(time.Now().Add(5 * time.Minute))
		err := ipc.WriteFrame(c.conn, ipc.Request{ID: c.id, Op: op, Body: b})
		if err == nil {
			break
		}
		c.reset()
		if attempt > 0 {
			return &TransportError{err}
		}
	}
	var resp ipc.Response
	if err := ipc.ReadFrame(c.conn, &resp); err != nil {
		c.reset()
		return &TransportError{err}
	}
	if resp.ID != c.id {
		c.reset()
		return errors.New("ipc: response for another request")
	}
	if !resp.OK {
		return &ErrOp{resp.Error}
	}
	if out == nil {
		return nil
	}
	if raw, ok := out.(*json.RawMessage); ok {
		*raw = append((*raw)[:0], resp.Body...)
		return nil
	}
	return json.Unmarshal(resp.Body, out)
}

func (c *IPC) reset() {
	if c.conn != nil {
		c.conn.Close()
		c.conn = nil
	}
}

// Close closes the connection.
func (c *IPC) Close() {
	c.mu.Lock()
	c.reset()
	c.mu.Unlock()
}
