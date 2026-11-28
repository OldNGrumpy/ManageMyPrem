// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package agentapi_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"mmp/common/devtrust"
	"mmp/common/envelope"
	"mmp/common/proto"
	"mmp/server/internal/agentapi"
	"mmp/server/internal/ca"
	"mmp/server/internal/config"
	"mmp/server/internal/fixture"
	"mmp/server/internal/jobs"
)

func start(t *testing.T, f *fixture.Fixture) string {
	t.Helper()
	cfg := &config.Config{InstallationID: f.Installation, NodeID: "n1"}
	s := agentapi.New(cfg, f.DB, log.New(io.Discard, "", 0), nil)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	pki := filepath.Join(f.Dir, "pki")
	go s.Serve(ctx, ln, filepath.Join(pki, "server.crt"), filepath.Join(pki, "server.key"), filepath.Join(pki, "device-ca.crt"))
	return "https://" + ln.Addr().String() + "/v1/"
}

func client(t *testing.T, f *fixture.Fixture, certDir string) *http.Client {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(filepath.Join(certDir, "tls.crt"), filepath.Join(certDir, "tls.key"))
	if err != nil {
		t.Fatal(err)
	}
	c, _ := ca.ReadCert(filepath.Join(f.Dir, "pki", "tls-ca.crt"))
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return &http.Client{Transport: &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13,
		RootCAs: pool, ServerName: "localhost", Certificates: []tls.Certificate{cert}}}, Timeout: 30 * time.Second}
}

func types(t *testing.T, objs []json.RawMessage) []string {
	var out []string
	for _, o := range objs {
		var e envelope.Envelope
		json.Unmarshal(o, &e)
		out = append(out, e.Type)
	}
	return out
}

func TestWork(t *testing.T) {
	f := fixture.New(t, fixture.Script("lab.a", "true", "text"), fixture.Script("lab.b", "true", "text"))
	base := start(t, f)
	c := client(t, f, filepath.Join(f.Dir, "agent"))
	ctx := context.Background()
	id, _, err := f.Creator.Create(ctx, jobs.Request{DeviceID: f.DeviceID, TaskDigest: f.Tasks["lab.uptime"], CreatedBy: "t"})
	if err != nil {
		t.Fatal(err)
	}
	get := func(q string) (int, proto.WorkResponse) {
		var resp *http.Response
		for i := 0; i < 50; i++ {
			if resp, err = c.Get(base + "work?" + q); err == nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var wr proto.WorkResponse
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode == 200 {
			if err := proto.Decode(b, &wr); err != nil {
				t.Fatal(err)
			}
		}
		return resp.StatusCode, wr
	}
	st, wr := get("wait=1")
	got := fmt.Sprint(types(t, wr.Objects))
	if st != 200 || got != "[POLICY BASELINE DEVICE_RECORD CATALOG TASK TASK TASK]" || len(wr.Jobs) != 1 {
		t.Fatalf("first work: %d %s %d jobs", st, got, len(wr.Jobs))
	}
	// Items in ascending digest order (R141).
	var ds []string
	for _, o := range wr.Objects[4:] {
		d, _ := devtrust.Digest(o)
		ds = append(ds, d)
	}
	if !sort.StringsAreSorted(ds) {
		t.Fatal("catalog items not in digest order")
	}
	var state string
	f.DB.QueryRow("SELECT state FROM jobs WHERE job_id = ?", id).Scan(&state)
	if state != "delivered" {
		t.Fatalf("job %s after delivery", state)
	}
	// Up to date and nothing due: 204 after the wait; the delivered job isn't re-sent within 10 min (D2).
	if st, _ := get("wait=1&policy=1&baseline=1&record=1&catalog=1"); st != 204 {
		t.Fatalf("up to date: %d", st)
	}
	// Resumed catalog delivery: header, then only the items after catalog_after.
	st, wr = get("wait=1&policy=1&baseline=1&record=1&catalog=0&catalog_pending=1&catalog_after=" + ds[0])
	if st != 200 || len(wr.Objects) != 3 || fmt.Sprint(types(t, wr.Objects)) != "[CATALOG TASK TASK]" {
		t.Fatalf("resume: %d %v", st, types(t, wr.Objects))
	}
	// A new job wakes a waiting long poll (change log tailer, 5.4).
	done := make(chan int, 1)
	go func() { st, wr := get("wait=20&policy=1&baseline=1&record=1&catalog=1"); done <- st*10 + len(wr.Jobs) }()
	time.Sleep(700 * time.Millisecond)
	f.Creator.Create(ctx, jobs.Request{DeviceID: f.DeviceID, TaskDigest: f.Tasks["lab.a"], CreatedBy: "t"})
	select {
	case v := <-done:
		if v != 2001 {
			t.Fatalf("woken long poll: %d", v)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("long poll not woken")
	}
	// T77 / R131: a blocked device is refused on the next request of an open connection.
	f.DB.Exec("UPDATE devices SET state = 'blocked' WHERE device_id = ?", f.DeviceID)
	resp, err := c.Get(base + "work?wait=1")
	if err == nil {
		var e proto.Error
		json.NewDecoder(resp.Body).Decode(&e)
		resp.Body.Close()
		if resp.StatusCode != 403 || e.Error != proto.ErrDeviceBlocked {
			t.Fatalf("blocked device: %d %+v", resp.StatusCode, e)
		}
	}
}

// T37-like: a client certificate from another CA is refused in the handshake.
func TestForeignClientCert(t *testing.T) {
	f := fixture.New(t)
	base := start(t, f)
	other := t.TempDir()
	if err := ca.InitPKI(filepath.Join(other, "pki"), []string{"x"}); err != nil {
		t.Fatal(err)
	}
	dca, _ := ca.LoadAuthority(filepath.Join(other, "pki"), "device-ca")
	key, cert := issue(t, dca, f.DeviceID)
	ca.WriteKey(filepath.Join(other, "tls.key"), key)
	ca.WriteCert(filepath.Join(other, "tls.crt"), cert)
	c := client(t, f, other)
	time.Sleep(200 * time.Millisecond)
	if resp, err := c.Get(base + "work?wait=1"); err == nil {
		resp.Body.Close()
		t.Fatalf("foreign device certificate accepted: %d", resp.StatusCode)
	}
}
