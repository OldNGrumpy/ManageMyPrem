// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package agent

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"syscall"
	"testing"
	"time"

	"mmp/client/internal/cngkey"
	"mmp/common/ipc"
)

// fakeConn answers every request frame with ok (body {"provider":"p","name":"n","storage":"tpm"}) or with the
// configured error code; failWrite and failRead break it the way a closed executor end does.
type fakeConn struct {
	failWrite, failRead error
	code                string
	out, in             bytes.Buffer
	calls               *int
}

func (f *fakeConn) Write(b []byte) (int, error) {
	if f.failWrite != nil {
		return 0, f.failWrite
	}
	f.out.Write(b)
	raw := f.out.Bytes()
	if len(raw) < 4 || len(raw) < 4+int(binary.BigEndian.Uint32(raw)) {
		return len(b), nil // the frame isn't complete yet
	}
	var req ipc.Request
	if err := ipc.ReadFrame(&f.out, &req); err == nil {
		*f.calls++
		resp := ipc.Response{ID: req.ID, OK: f.code == "", Error: f.code, Body: []byte(`{"provider":"p","name":"n","storage":"tpm"}`)}
		ipc.WriteFrame(&f.in, resp)
	}
	return len(b), nil
}

func (f *fakeConn) Read(b []byte) (int, error) {
	if f.failRead != nil {
		return 0, f.failRead
	}
	return f.in.Read(b)
}
func (f *fakeConn) Close() error                  { return nil }
func (f *fakeConn) SetDeadline(t time.Time) error { return nil }

// N358: the IPC client waits for an executor endpoint that is briefly missing, resends a request whose write failed
// on a new connection, doesn't resend after a failed read, and reports transport failures as TransportError.
func TestIPCRetry(t *testing.T) {
	calls := 0
	var slept time.Duration
	sleep := func(d time.Duration) { slept += d }

	// Endpoint missing twice, then there.
	dials := 0
	c := &IPC{RetryFor: time.Minute, sleep: sleep, dialFn: func() (conn, error) {
		dials++
		if dials < 3 {
			return nil, syscall.ENOENT
		}
		return &fakeConn{calls: &calls}, nil
	}}
	if err := c.Call("status", map[string]any{}, nil); err != nil || dials != 3 || slept == 0 {
		t.Fatalf("missing endpoint: %v after %d dials, slept %v", err, dials, slept)
	}

	// The executor closed the connection: the write fails, the request goes once more on a new connection.
	c.conn = &fakeConn{failWrite: syscall.EPIPE, calls: &calls}
	calls = 0
	if err := c.Call("status", map[string]any{}, nil); err != nil || calls != 1 {
		t.Fatalf("closed connection: %v, %d calls", err, calls)
	}

	// A failed read is not resent (the executor may have run the op).
	dials = 3
	c.conn = &fakeConn{failRead: io.ErrUnexpectedEOF, calls: &calls}
	calls = 0
	err := c.Call("status", map[string]any{}, nil)
	var te *TransportError
	if !errors.As(err, &te) || calls != 1 {
		t.Fatalf("failed read: %v, %d calls", err, calls)
	}

	// No endpoint for the whole retry time: a TransportError.
	c = &IPC{RetryFor: time.Nanosecond, sleep: sleep, dialFn: func() (conn, error) { return nil, syscall.ENOENT }}
	if err := c.Call("status", map[string]any{}, nil); !errors.As(err, &te) {
		t.Fatalf("no endpoint: %v", err)
	}

	// A failed server check isn't retried.
	dials = 0
	c = &IPC{RetryFor: time.Minute, sleep: sleep, dialFn: func() (conn, error) { dials++; return nil, errors.New("ipc: owner mismatch") }}
	if err := c.Call("status", map[string]any{}, nil); err == nil || dials != 1 {
		t.Fatalf("server check: %v after %d dials", err, dials)
	}

	// An executor answer (ok: false) is an ErrOp, not a TransportError.
	c = &IPC{dialFn: func() (conn, error) { return &fakeConn{code: "E_INTERNAL", calls: &calls}, nil }}
	err = c.Call("status", map[string]any{}, nil)
	var op *ErrOp
	if !errors.As(err, &op) || errors.As(err, &te) {
		t.Fatalf("error answer: %v", err)
	}
}

// N358: newTLSKey takes a key file only when the executor answered; a transport error fails (renewal: keep the
// certificate and renew-now), unless the caller allows the file after repeated tries (enrollment).
func TestTLSKeyNoExecutor(t *testing.T) {
	useCNG = true
	t.Cleanup(func() {
		useCNG = false
		openCNG = func(r *cngkey.Ref) (crypto.Signer, error) { return cngkey.Open(r) }
	})
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	openCNG = func(r *cngkey.Ref) (crypto.Signer, error) { return k, nil }
	logger := log.New(io.Discard, "", 0)
	calls := 0
	answering := &IPC{dialFn: func() (conn, error) { return &fakeConn{calls: &calls}, nil }}
	refusing := &IPC{dialFn: func() (conn, error) { return &fakeConn{code: "E_INTERNAL", calls: &calls}, nil }}
	gone := &IPC{RetryFor: time.Nanosecond, sleep: func(time.Duration) {}, dialFn: func() (conn, error) { return nil, syscall.ENOENT }}

	if key, err := newTLSKey(answering, logger); err != nil || key.ref == nil || key.ref.Name != "n" {
		t.Fatalf("CNG key: %v %+v", err, key)
	}
	if key, err := newTLSKey(refusing, logger); err != nil || key.ref != nil || len(key.pem) == 0 {
		t.Fatalf("executor said no: want a key file: %v %+v", err, key)
	}
	openCNG = func(r *cngkey.Ref) (crypto.Signer, error) { return nil, errors.New("NTE_BAD_KEYSET") }
	if key, err := newTLSKey(answering, logger); err != nil || key.ref != nil || len(key.pem) == 0 {
		t.Fatalf("CNG open failed: want a key file: %v %+v", err, key)
	}
	if key, err := newTLSKey(gone, logger); !errors.Is(err, errNoExecutor) || key != nil {
		t.Fatalf("executor not reachable: want errNoExecutor: %v %+v", err, key)
	}
	if key, err := newTLSKeyOpt(gone, logger, true); err != nil || key.ref != nil || len(key.pem) == 0 {
		t.Fatalf("enrollment after repeated tries: want a key file: %v %+v", err, key)
	}

	// A renewal stops before asking the server when the executor doesn't answer (renew-now stays).
	a := &Agent{Log: logger, IPC: gone}
	if err := a.renew(context.Background()); !errors.Is(err, errNoExecutor) {
		t.Fatalf("renew without the executor: %v", err)
	}
}
