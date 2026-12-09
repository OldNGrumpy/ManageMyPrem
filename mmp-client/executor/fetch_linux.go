// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package executor

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"mmp/client/egress"
	"mmp/common/payload"
)

// EgressFetcher is the Linux Fetcher (LLD Client 8.9 step 1, 7.2): the download runs in a transient unit,
// mmp-fetch-<run>.service, that may reach only loopback, through mmp-egress with credentials registered for that
// unit and the manifest's host:port. The credentials go to a root-only file, never a command line (D26).
type EgressFetcher struct {
	X         *Executor
	Self      string // this executor binary (the unit runs "mmp-executor fetch")
	TrustPath string // /etc/mmp/trust.json
	Control   string // /run/mmp-egress/ctl.sock
	Proxy     string // 127.0.0.1:8458
}

func random(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (f *EgressFetcher) Fetch(ctx context.Context, jobID, raw, sum string, spec *payload.ArtifactSpec) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	hp := strings.ToLower(u.Hostname()) + ":" + port
	// The port is the signed origin's (N260). A private address (the lab's MMP server) is allowed only through the
	// signed egress_rules internal_repos, pushed before every registration in case mmp-egress restarted.
	if err := f.X.PushEgressRules(f.Control); err != nil {
		return "", err
	}
	b := make([]byte, 8)
	rand.Read(b)
	run := hex.EncodeToString(b)
	unit := "mmp-fetch-" + run + ".service"
	user, pass := "t"+run, random(16)
	if err := egress.Call(f.Control, egress.OpRegister, egress.Task{User: user, Pass: pass, RunID: run, Mode: "artifact", Hosts: []string{hp},
		ExpiresAt: time.Now().Add(time.Hour).Unix(), Unit: unit, UID: 0}); err != nil {
		return "", err
	}
	defer egress.Call(f.Control, egress.OpUnregister, map[string]string{"run_id": run})
	dir := filepath.Join(f.X.Dir, "staging")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	creds := filepath.Join(dir, run+".proxy")
	if err := os.WriteFile(creds, []byte("http://"+user+":"+pass+"@"+f.Proxy), 0o600); err != nil {
		return "", err
	}
	defer os.Remove(creds)
	part := filepath.Join(dir, jobID+".part")
	allow := append(append([]string{}, spec.Origins...), spec.RedirectOrigins...)
	args := []string{"--unit", unit, "--wait", "--collect", "--quiet", "--property=IPAddressDeny=any", "--property=IPAddressAllow=localhost",
		"--property=NoNewPrivileges=yes", "--property=PrivateTmp=yes", "--property=ProtectHome=yes", "--property=LimitCORE=0", f.Self, "fetch",
		"--url", unitArg(raw), "--out", part, "--proxy-file", creds, "--trust", f.TrustPath, "--max-bytes", fmt.Sprint(MaxArtifactBytes)}
	for _, a := range allow {
		args = append(args, "--allow", unitArg(a))
	}
	cctx, cancel := context.WithTimeout(ctx, time.Hour)
	defer cancel()
	if out, err := exec.CommandContext(cctx, "/usr/bin/systemd-run", args...).CombinedOutput(); err != nil {
		os.Remove(part)
		return "", fmt.Errorf("download unit: %v: %s", err, strings.TrimSpace(string(out)))
	}
	dst := filepath.Join(dir, jobID+"."+f.X.Update.Ext())
	if err := os.Rename(part, dst); err != nil {
		return "", err
	}
	return dst, nil
}
