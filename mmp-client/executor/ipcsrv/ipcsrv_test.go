// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows

package ipcsrv

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"mmp/common/ipc"
)

// The executor answers only the agent's UID; any other caller is closed without a response (Common 11.1).
func TestPeerCheck(t *testing.T) {
	for _, allowed := range []bool{true, false} {
		path := filepath.Join(t.TempDir(), "x.sock")
		uid := os.Getuid()
		if !allowed {
			uid++
		}
		rejected := make(chan bool, 1)
		s := &Server{Path: path, AgentUID: uid, GID: -1, Log: log.New(io.Discard, "", 0), Rejected: func() { rejected <- true },
			Handle: func(ctx context.Context, op string, body json.RawMessage) (any, error) {
				return map[string]string{"op": op}, nil
			}}
		ctx, cancel := context.WithCancel(context.Background())
		go s.Serve(ctx)
		var c *net.UnixConn
		var err error
		for i := 0; i < 50; i++ {
			if c, err = net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"}); err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(2 * time.Second))
		ipc.WriteFrame(c, ipc.Request{ID: 1, Op: "status", Body: json.RawMessage(`{}`)})
		var resp ipc.Response
		err = ipc.ReadFrame(c, &resp)
		if allowed && (err != nil || !resp.OK || string(resp.Body) != `{"op":"status"}`) {
			t.Fatalf("allowed caller: %v %+v", err, resp)
		}
		if !allowed {
			if err == nil {
				t.Fatal("other UID got a response")
			}
			select {
			case <-rejected:
			case <-time.After(time.Second):
				t.Fatal("rejection not recorded (W_IPC_REJECTED)")
			}
		}
		if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o660 {
			t.Fatalf("socket mode: %v %v", st.Mode(), err)
		}
		c.Close()
		cancel()
	}
}
