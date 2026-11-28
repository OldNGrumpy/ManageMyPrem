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
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mmp/common/payload"
)

// Slice 9b: repo-egress mode (LLD Client 7.1, 7.3, 7.3.1): the allowlist from enabled repo files, egress_rules hosts,
// mirror domains and internal repos, ports, plain HTTP forwarding and learned redirects (one hop, subdomain only from
// a learned host), task_info.
func TestRepoMode(t *testing.T) {
	root := t.TempDir()
	w := func(p, s string) {
		os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755)
		os.WriteFile(filepath.Join(root, p), []byte(s), 0o644)
	}
	w("etc/apt/sources.list", "deb http://archive.ubuntu.com/ubuntu noble main\n# deb http://commented.example.com/ x y\n")
	w("etc/apt/sources.list.d/x.sources", "Types: deb\nURIs: https://ppa.example.org/x\nSuites: noble\n\nTypes: deb\nURIs: https://off.example.org/\nEnabled: no\n")
	w("etc/yum.repos.d/r.repo", "[baseos]\nbaseurl=https://cdn.example.com/$releasever/os\nenabled=1\n[ml]\nmirrorlist=https://mirrors.rockylinux.org/x\nenabled=1\n[off]\nbaseurl=https://disabled.example.com/\nenabled=0\n")
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "archive.ubuntu.com":
			http.Redirect(w, r, "http://mirror.example.net/ubuntu/x", http.StatusFound)
		case "mirror.example.net":
			if r.URL.Path == "/chain" {
				http.Redirect(w, r, "http://other.example.org/x", http.StatusFound)
				return
			}
			http.Redirect(w, r, "http://sub.mirror.example.net/y", http.StatusFound)
		default:
			io.WriteString(w, "ok")
		}
	}))
	defer up.Close()
	p := &Proxy{Log: log.New(io.Discard, "", 0), Now: time.Now, RepoRoot: root,
		Owner:    func(_, _ *net.TCPAddr) (uint64, uint32, bool, error) { return 42, 0, true, nil },
		CgroupOf: func(string) (uint64, error) { return 42, nil },
		Resolve: func(_ context.Context, h string) ([]net.IP, error) {
			if h == "repo.corp.lan" {
				return []net.IP{net.ParseIP("10.20.5.7")}, nil
			}
			return []net.IP{net.ParseIP("93.184.216.34")}, nil
		},
		Dial: func(ctx context.Context, addr string) (net.Conn, error) {
			return net.Dial("tcp", up.Listener.Addr().String())
		}}
	if err := p.Register(Task{User: "u1", Pass: "0123456789abcdef", RunID: "r1", Mode: "repo", Unit: "mmp-task-r1.service"}); err != nil {
		t.Fatal(err)
	}
	if len(p.RepoNotices) != 1 || p.RepoNotices[0].Host != "mirrors.rockylinux.org" {
		t.Fatalf("mirror list notices %+v", p.RepoNotices)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go p.Serve(ctx, ln)
	auth := "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("u1:0123456789abcdef")) + "\r\n"
	try := func(method, target string) (int, *http.Response) {
		t.Helper()
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		host := target
		if strings.HasPrefix(target, "http://") {
			host = strings.SplitN(strings.TrimPrefix(target, "http://"), "/", 2)[0]
		}
		fmt.Fprintf(c, "%s %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", method, target, host, auth)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatalf("%s %s: %v", method, target, err)
		}
		return resp.StatusCode, resp
	}
	for _, c := range []struct {
		method, target string
		want           int
	}{
		{"CONNECT", "ppa.example.org:443", 200},
		{"CONNECT", "cdn.example.com:443", 200},
		{"CONNECT", "cdn.example.com:8443", 403},
		{"CONNECT", "off.example.org:443", 403},
		{"CONNECT", "disabled.example.com:443", 403},
		{"CONNECT", "mirrors.rockylinux.org:443", 403}, // a mirror list needs mirror_domains
		{"GET", "http://ppa.example.org/x", 403},       // https-only repo: no plain HTTP
		{"GET", "http://mirror.example.net/x", 403},    // not learned yet
		{"POST", "http://archive.ubuntu.com/x", 400},
		{"CONNECT", "repo.corp.lan:443", 403},
	} {
		if got, _ := try(c.method, c.target); got != c.want {
			t.Errorf("%s %s: %d, want %d", c.method, c.target, got, c.want)
		}
	}
	// A 302 from the configured http repo teaches mirror.example.net (this task only).
	if got, r := try("GET", "http://archive.ubuntu.com/ubuntu/dists"); got != 302 || r.Header.Get("Location") != "http://mirror.example.net/ubuntu/x" {
		t.Fatalf("repo redirect: %d", got)
	}
	if got, _ := try("GET", "http://mirror.example.net/ubuntu/x"); got != 302 { // allowed now; its own subdomain hop is learned
		t.Fatalf("learned host: %d", got)
	}
	if got, _ := try("GET", "http://sub.mirror.example.net/y"); got != 200 {
		t.Fatalf("subdomain of a learned host: %d", got)
	}
	try("GET", "http://mirror.example.net/chain") // cross-domain chain from a learned host: not learned
	if got, _ := try("GET", "http://other.example.org/x"); got != 403 {
		t.Fatalf("chained redirect learned: %d", got)
	}
	if h := p.TaskInfo("r1")["learned_hosts"].([]string); strings.Join(h, ",") != "http://mirror.example.net,http://sub.mirror.example.net" {
		t.Fatalf("learned %v", h)
	}
	// egress_rules: a mirror domain, an extra host on its port, an internal repo (private address, its port).
	p.SetRules(Rules{Digest: "sha256:r", Body: &payload.EgressRules{
		MirrorDomains: []payload.MirrorDomain{{Distro: "rocky", Domains: []string{"*.rockylinux.org"}}},
		Hosts:         []payload.EgressHost{{Host: "objects.example.com", Ports: []int64{443}, Purpose: "x"}},
		InternalRepos: []payload.InternalRepo{{Host: "repo.corp.lan", CIDRs: []string{"10.20.5.0/24"}, Ports: []int64{443}}}}})
	for _, c := range []struct {
		target string
		want   int
	}{{"mirrors.rockylinux.org:443", 200}, {"objects.example.com:443", 200}, {"objects.example.com:80", 403}, {"repo.corp.lan:443", 200}} {
		if got, _ := try("CONNECT", c.target); got != c.want {
			t.Errorf("with rules, CONNECT %s: %d, want %d", c.target, got, c.want)
		}
	}
	// Another task can't use what r1 learned.
	p.Register(Task{User: "u2", Pass: "fedcba9876543210", RunID: "r2", Mode: "repo", Unit: "mmp-task-r2.service"})
	auth = "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("u2:fedcba9876543210")) + "\r\n"
	if got, _ := try("GET", "http://mirror.example.net/ubuntu/x"); got != 403 {
		t.Fatalf("r2 used r1's learned host: %d", got)
	}
	p.Unregister("r1")
	if h := p.TaskInfo("r1")["learned_hosts"].([]string); len(h) != 0 {
		t.Fatal("learned hosts kept after unregister")
	}
}
