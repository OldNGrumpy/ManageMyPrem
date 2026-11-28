// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package egress

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"

	"mmp/common/ipc"
)

// Control-socket ops (7.2; client-internal, D17).
const (
	OpRegister   = "register_task"
	OpUnregister = "unregister_task"
	OpStats      = "stats"
	OpSetRules   = "set_rules"
	OpTaskInfo   = "task_info"
)

// ServeControl serves the control socket at path: root callers only (SO_PEERCRED), Common 11 framing.
func (p *Proxy) ServeControl(ctx context.Context, path string) error {
	os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	os.Chmod(path, 0o600)
	go func() { <-ctx.Done(); ln.Close() }()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go p.control(c.(*net.UnixConn))
	}
}

func (p *Proxy) control(c *net.UnixConn) {
	defer c.Close()
	raw, err := c.SyscallConn()
	if err != nil {
		return
	}
	var cred *unix.Ucred
	raw.Control(func(fd uintptr) { cred, _ = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
	if cred == nil || cred.Uid != 0 {
		p.Log.Printf("control: refused uid %v", cred)
		return
	}
	for {
		c.SetDeadline(time.Now().Add(5 * time.Minute))
		var req ipc.Request
		if err := ipc.ReadFrame(c, &req); err != nil {
			return
		}
		resp := ipc.Response{ID: req.ID, OK: true, Body: json.RawMessage("{}")}
		switch req.Op {
		case OpRegister:
			var t Task
			if err := json.Unmarshal(req.Body, &t); err != nil {
				resp.OK, resp.Error = false, "E_SCHEMA"
			} else if err := p.Register(t); err != nil {
				resp.OK, resp.Error = false, err.Error()
			}
		case OpUnregister:
			var b struct {
				RunID string `json:"run_id"`
			}
			json.Unmarshal(req.Body, &b)
			p.Unregister(b.RunID)
		case OpSetRules:
			var r Rules
			if err := json.Unmarshal(req.Body, &r); err != nil {
				resp.OK, resp.Error = false, "E_SCHEMA"
			} else {
				p.SetRules(r)
			}
		case OpTaskInfo:
			var b struct {
				RunID string `json:"run_id"`
			}
			json.Unmarshal(req.Body, &b)
			resp.Body, _ = json.Marshal(p.TaskInfo(b.RunID))
		case OpStats:
			resp.Body, _ = json.Marshal(p.Stats())
		default:
			resp.OK, resp.Error = false, "E_UNKNOWN_OP"
		}
		if err := ipc.WriteFrame(c, resp); err != nil {
			return
		}
	}
}

// Call is the executor's side of the control socket: one op, one answer.
func Call(path, op string, body any) error { return CallOut(path, op, body, nil) }

// CallOut is Call with the answer's body decoded into out (nil: ignored).
func CallOut(path, op string, body, out any) error {
	c, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	b, _ := json.Marshal(body)
	if err := ipc.WriteFrame(c, ipc.Request{ID: 1, Op: op, Body: b}); err != nil {
		return err
	}
	var resp ipc.Response
	if err := ipc.ReadFrame(c, &resp); err != nil {
		return err
	}
	if !resp.OK {
		return errors.New("egress: " + op + ": " + resp.Error)
	}
	if out != nil {
		return json.Unmarshal(resp.Body, out)
	}
	return nil
}
