// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build linux

package egress

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"mmp/common/payload"
)

// TestProxy: credentials (407), the socket's owner (403, D26), listed host:port only, the destination check
// (private only for an internal host, never loopback), CONNECT only, and an allowed tunnel that relays bytes to
// the checked address (7.3, T14, T15).
func TestProxy(t *testing.T) {
	up, _ := net.Listen("tcp", "127.0.0.1:0")
	defer up.Close()
	go func() {
		for {
			c, err := up.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	owner := uint64(42)
	var dialled []string
	p := &Proxy{Log: log.New(io.Discard, "", 0), Now: time.Now,
		Owner:    func(_, _ *net.TCPAddr) (uint64, uint32, bool, error) { return owner, 0, true, nil },
		CgroupOf: func(string) (uint64, error) { return 42, nil },
		Resolve: func(_ context.Context, h string) ([]net.IP, error) {
			switch h {
			case "mmp.example.test":
				return []net.IP{net.ParseIP("192.168.77.10")}, nil
			case "loop.lan":
				return []net.IP{net.ParseIP("127.0.0.1")}, nil
			case "private.lan":
				return []net.IP{net.ParseIP("10.0.0.5")}, nil
			case "meta.lan":
				return []net.IP{net.ParseIP("169.254.169.254")}, nil
			}
			return []net.IP{net.ParseIP("93.184.216.34")}, nil
		},
		Dial: func(ctx context.Context, addr string) (net.Conn, error) {
			dialled = append(dialled, addr)
			return net.Dial("tcp", up.Addr().String())
		}}
	if err := p.Register(Task{User: "u1", Pass: "0123456789abcdef", RunID: "r1", Mode: "artifact", Unit: "mmp-fetch-r1.service",
		Hosts: []string{"pkg.example.com:443", "mmp.example.test:8446", "loop.lan:443", "meta.lan:443", "private.lan:443"}}); err != nil {
		t.Fatal(err)
	}
	// N260: a private address only through the signed internal_repos, and only inside its cidrs; loopback and
	// metadata never. Before the rules arrive, mmp.example.test is refused too.
	setRules := func() {
		p.SetRules(Rules{Digest: "sha256:r", Body: &payload.EgressRules{InternalRepos: []payload.InternalRepo{
			{Host: "mmp.example.test", CIDRs: []string{"192.168.77.0/24"}, Ports: []int64{443}},
			{Host: "private.lan", CIDRs: []string{"10.1.0.0/16"}, Ports: []int64{443}},
			{Host: "loop.lan", CIDRs: []string{"10.0.0.0/8"}, Ports: []int64{443}}}}})
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go p.Serve(ctx, ln)
	try := func(method, target, user, pass string) (int, net.Conn, *bufio.Reader) {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(c, "%s %s HTTP/1.1\r\nHost: %s\r\n", method, target, target)
		if user != "" {
			fmt.Fprintf(c, "Proxy-Authorization: Basic %s\r\n", base64.StdEncoding.EncodeToString([]byte(user+":"+pass)))
		}
		fmt.Fprint(c, "\r\n")
		br := bufio.NewReader(c)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("%s %s: %v", method, target, err)
		}
		return resp.StatusCode, c, br
	}
	for _, c := range []struct {
		method, target, user, pass string
		want                       int
	}{
		{"CONNECT", "pkg.example.com:443", "", "", 407},
		{"CONNECT", "pkg.example.com:443", "u1", "wrong-password-xx", 407},
		{"GET", "http://pkg.example.com/x", "u1", "0123456789abcdef", 400},
		{"CONNECT", "other.example.com:443", "u1", "0123456789abcdef", 403},
		{"CONNECT", "pkg.example.com:8443", "u1", "0123456789abcdef", 403},
		{"CONNECT", "private.lan:443", "u1", "0123456789abcdef", 403},
		{"CONNECT", "loop.lan:443", "u1", "0123456789abcdef", 403},
		{"CONNECT", "meta.lan:443", "u1", "0123456789abcdef", 403},
		{"CONNECT", "93.184.216.34:443", "u1", "0123456789abcdef", 403},
		{"CONNECT", "mmp.example.test:8446", "u1", "0123456789abcdef", 403},
	} {
		if code, conn, _ := try(c.method, c.target, c.user, c.pass); code != c.want {
			t.Errorf("%s %s as %s: %d, want %d", c.method, c.target, c.user, code, c.want)
		} else {
			conn.Close()
		}
	}
	setRules()
	for _, target := range []string{"private.lan:443", "loop.lan:443", "meta.lan:443"} { // 10.0.0.5 is outside 10.1/16
		if code, conn, _ := try("CONNECT", target, "u1", "0123456789abcdef"); code != 403 {
			t.Errorf("%s with rules: %d", target, code)
		} else {
			conn.Close()
		}
	}
	owner = 7 // another unit's socket
	if code, conn, _ := try("CONNECT", "pkg.example.com:443", "u1", "0123456789abcdef"); code != 403 {
		t.Fatalf("wrong owner: %d", code)
	} else {
		conn.Close()
	}
	owner = 42
	for _, target := range []string{"pkg.example.com:443", "mmp.example.test:8446"} {
		code, conn, br := try("CONNECT", target, "u1", "0123456789abcdef")
		if code != 200 {
			t.Fatalf("%s: %d", target, code)
		}
		io.WriteString(conn, "ping")
		buf := make([]byte, 4)
		if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "ping" {
			t.Fatalf("relay: %q %v", buf, err)
		}
		conn.Close()
	}
	if strings.Join(dialled, " ") != "93.184.216.34:443 192.168.77.10:8446" {
		t.Fatalf("dialled %v (the checked addresses)", dialled)
	}
	p.Unregister("r1")
	if code, conn, _ := try("CONNECT", "pkg.example.com:443", "u1", "0123456789abcdef"); code != 407 {
		t.Fatalf("after unregister: %d", code)
	} else {
		conn.Close()
	}
}
