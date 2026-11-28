// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build windows

package ipcsrv

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"mmp/client/internal/winpipe"
	"mmp/common/ipc"
)

var runs int

type syncBuf struct {
	mu sync.Mutex
	b  []byte
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	s.b = append(s.b, p...)
	s.mu.Unlock()
	return len(p), nil
}
func (s *syncBuf) String() string { s.mu.Lock(); defer s.mu.Unlock(); return string(s.b) }

// N358: a pipe instance is always listening. A client that closes its connection and dials again at once (an
// agent restart), and clients that connect while another is connected, never find the name gone
// (ERROR_FILE_NOT_FOUND), and every connection gets its answer. Runs as an administrator on a Windows lab host (the
// pipe owner is the test's own user).
func TestPipeAlwaysListening(t *testing.T) {
	tok := windows.GetCurrentProcessToken()
	u, err := tok.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := u.User.Sid.String()
	runs++
	name := fmt.Sprintf(`\\.\pipe\mmp-test-%d-%d`, os.Getpid(), runs)
	var logBuf syncBuf
	t.Cleanup(func() {
		if t.Failed() {
			t.Log("server log:\n" + logBuf.String())
		}
	})
	s := &Server{Path: name, AgentSID: sid, ExecutorSID: sid, Log: log.New(&logBuf, "", log.Lmicroseconds),
		Handle: func(ctx context.Context, op string, body json.RawMessage) (any, error) {
			return map[string]string{"op": op}, nil
		}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Serve(ctx)
	time.Sleep(200 * time.Millisecond)

	call := func(c *winpipe.Conn, id int64) error {
		c.SetDeadline(time.Now().Add(5 * time.Second))
		if err := ipc.WriteFrame(c, ipc.Request{ID: id, Op: "status", Body: json.RawMessage(`{}`)}); err != nil {
			return err
		}
		var resp ipc.Response
		if err := ipc.ReadFrame(c, &resp); err != nil {
			return err
		}
		if !resp.OK || resp.ID != id {
			return fmt.Errorf("bad response %+v", resp)
		}
		return nil
	}
	// A long-lived connection (the old agent) stays open while others come and go.
	held, err := winpipe.Dial(name, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := call(held, 1); err != nil {
		t.Fatal(err)
	}
	// Close and redial at once, 200 times: no gap.
	for i := 0; i < 200; i++ {
		c, err := winpipe.Dial(name, 0)
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		if err := call(c, int64(i)); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
		c.Close()
	}
	// The held connection closes and a new one dials in the same moment (the restart), 50 times.
	for i := 0; i < 50; i++ {
		held.Close()
		c, err := winpipe.Dial(name, 0)
		if err != nil {
			t.Fatalf("restart %d: %v", i, err)
		}
		if err := call(c, 1); err != nil {
			t.Fatalf("restart call %d: %v", i, err)
		}
		held = c
	}
	held.Close()
	// Several at once.
	var wg sync.WaitGroup
	errs := make(chan error, 6)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c, err := winpipe.Dial(name, 5*time.Second)
			if err != nil {
				errs <- fmt.Errorf("parallel dial %d: %w", i, err)
				return
			}
			defer c.Close()
			if err := call(c, int64(i)); err != nil {
				errs <- fmt.Errorf("parallel call %d: %w", i, err)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}
