// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows

package e2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mmp/client/agent"
	"mmp/client/executor"
	"mmp/client/executor/ipcsrv"
	"mmp/client/run/stub"
	"mmp/client/trust"
	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/common/signer"
	"mmp/common/testauthn"
	"mmp/common/webauthn"

	_ "github.com/go-sql-driver/mysql"
)

type env struct {
	t   *testing.T
	dir string
	bin string
	cfg string
}

func (e *env) run(name string, args ...string) string {
	e.t.Helper()
	cmd := exec.Command(filepath.Join(e.bin, name), args...)
	cmd.Dir = e.dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		e.t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return string(out)
}

func (e *env) p(name string) string { return filepath.Join(e.dir, name) }

func freePort(t *testing.T) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestEndToEnd(t *testing.T) {
	base := os.Getenv("MMP_TEST_DSN")
	if base == "" {
		t.Skip("MMP_TEST_DSN not set")
	}
	base = strings.TrimSuffix(base, "/") + "/"
	e := &env{t: t, dir: t.TempDir()}
	e.bin = filepath.Join(e.dir, "bin")
	build := exec.Command("go", "build", "-o", e.bin+"/", "./cmd/mmp-server", "./cmd/mmp-admin", "./cmd/mmp-sign")
	build.Dir = "../mmp-server"
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	// mmp-approve with the TEST-ONLY software authenticator (build tag mmptest; release builds never have it).
	build = exec.Command("go", "build", "-tags", "mmptest", "-o", e.bin+"/", "./cmd/mmp-approve")
	build.Dir = "../mmp-server"
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build mmp-approve: %v\n%s", err, out)
	}
	// mmp-sign reads the passphrase from the terminal; tests use MMP_SIGN_PASSPHRASE. Its home holds config.json and
	// the journal; there is no OS key store in CI, so the head copy is the LAB FALLBACK file.
	t.Setenv("MMP_SIGN_PASSPHRASE", "e2e passphrase, test only")
	t.Setenv("MMP_SIGN_HOME", e.p("signer"))

	// Database.
	dbName := fmt.Sprintf("mmp_e2e_%d", time.Now().UnixNano())
	admin, err := sql.Open("mysql", base)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec("CREATE DATABASE " + dbName + " CHARACTER SET utf8mb4 COLLATE utf8mb4_bin"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Exec("DROP DATABASE " + dbName); admin.Close() })

	// N154 (slice 12): the servers run with the three least-privilege accounts (run time, retention, migration) of
	// mmp-admin db grants, when MMP_TEST_DSN may create accounts; otherwise with the test account.
	dbCfg := map[string]string{"dsn": base + dbName}
	var grants func()
	if acc, err := e2eAccounts(t, admin, base, dbName); err == nil {
		dbCfg = map[string]string{"dsn": acc[0], "retention_dsn": acc[1], "migrate_dsn": acc[2]}
		apply := func(args ...string) {
			script := e.run("mmp-admin", append([]string{"db", "grants", "--schema", dbName}, args...)...)
			for _, l := range strings.Split(script, "\n") {
				if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "--") {
					if _, err := admin.Exec(strings.TrimSuffix(l, ";")); err != nil {
						t.Fatalf("%s: %v", l, err)
					}
				}
			}
		}
		apply("--app", "", "--retention", "", "--migrate", acc[3]+"@%") // the migration account first
		grants = func() { apply("--app", acc[4]+"@%", "--retention", acc[5]+"@%", "--migrate", acc[3]+"@%") }
		t.Logf("N154: run time %s, retention %s, migration %s", acc[4], acc[5], acc[3])
	} else {
		t.Logf("N154 accounts not created (%v): the servers run with MMP_TEST_DSN", err)
	}

	// Offline: the signers' key files (the slice-2a build notes). Simple mode first: one trust root, one catalog signer.
	keyID := map[string]string{}
	for _, k := range []string{"root1", "root2", "root3", "cat1", "cat2"} {
		out := e.run("mmp-sign", "key", "new", "--out", e.p(k+".key"), "--label", k, "--policy-entry", e.p(k+".entry.json"),
			"--kdf-memory-mib", "8", "--kdf-passes", "1")
		keyID[k] = strings.Fields(strings.SplitN(out, "key ID", 2)[1])[0]
	}
	if out := e.run("mmp-sign", "key", "show", e.p("root1.key")); !strings.Contains(out, keyID["root1"]) {
		t.Fatalf("key show: %s", out)
	}

	// Server side, with the commands of the slice-2a build notes.
	inst := strings.TrimSpace(e.run("mmp-admin", "new-id"))
	e.run("mmp-sign", "init", "--installation", inst, "--trust-root-key-id", keyID["root1"], "--keystore", "file")
	port, adminPort, enrollPort, artPort := freePort(t), freePort(t), freePort(t), freePort(t)
	if out := e.run("mmp-admin", "pki", "init", "--out", e.p("pki"), "--name", "localhost", "--name", "127.0.0.1"); !strings.Contains(out, "server TLS CA pin sha256:") {
		t.Fatalf("pki init: %s", out)
	}
	e.run("mmp-admin", "keys", "new-job-key", "--out", e.p("job.key"), "--policy-entry", e.p("job-entry.json"))
	cfg := map[string]any{
		"installation_id": inst, "public_names": []string{"localhost"}, "node_id": "e2e",
		"listen": map[string]string{"agent": fmt.Sprintf("127.0.0.1:%d", port), "admin": fmt.Sprintf("127.0.0.1:%d", adminPort),
			"enroll": fmt.Sprintf("127.0.0.1:%d", enrollPort), "artifacts": fmt.Sprintf("127.0.0.1:%d", artPort)},
		"artifacts": map[string]string{"dir": e.p("artifacts")},
		"enroll":    map[string]int{"rate_per_min": 1000}, // the stubbed devices all enroll from 127.0.0.1
		"admin":     map[string]any{"rp_id": "localhost", "server_name": "localhost", "origins": []string{fmt.Sprintf("https://localhost:%d", adminPort)}},
		"db":        dbCfg,
		"keys":      map[string]string{"job": e.p("job.key")},
		"tls": map[string]string{"cert": e.p("pki/server.crt"), "key": e.p("pki/server.key"), "device_ca": e.p("pki/device-ca.crt"),
			"pki_dir": e.p("pki")},
		"trust_root_key_ids": []string{keyID["root1"]},
		"rollout":            map[string]int{"tick_s": 2},
	}
	cb, _ := json.MarshalIndent(cfg, "", "  ")
	os.WriteFile(e.p("server.json"), cb, 0o600)
	e.cfg = e.p("server.json")
	e.run("mmp-server", "migrate", "--config", e.cfg)
	if grants != nil {
		grants() // N154: the run-time and retention grants need the tables
	}
	e.run("mmp-admin", "trust-file", "--config", e.cfg, "--server-tls-ca", e.p("pki/tls-ca.crt"), "--server-name", "localhost",
		"--agent-url", fmt.Sprintf("https://localhost:%d/v1/", port), "--enroll-url", fmt.Sprintf("https://localhost:%d/v1/", enrollPort),
		"--out", e.p("trust.json"))

	// round: export a draft, review it, sign it, import the envelope (LLD Server 6.1).
	round := func(name string, export []string, keys ...string) string {
		t.Helper()
		draftPath := e.p(name + ".draft.json")
		e.run("mmp-admin", append(append([]string{"export"}, export...), "--config", e.cfg, "--out", draftPath)...)
		review := e.run("mmp-sign", "review", draftPath)
		if !strings.Contains(review, "=== mmp-sign review") || strings.Contains(review, "BOOTSTRAP") {
			t.Fatalf("review of %s:\n%s", name, review)
		}
		args := []string{"sign", "--yes"}
		for _, k := range keys {
			args = append(args, "--key", "file:"+e.p(k+".key"))
		}
		out := e.run("mmp-sign", append(args, draftPath)...)
		if !strings.Contains(out, "ready for: mmp-admin import") {
			t.Fatalf("sign %s:\n%s", name, out)
		}
		out = e.run("mmp-admin", "import", "--config", e.cfg, e.p(name+".env"))
		if !strings.HasPrefix(out, "imported ") {
			t.Fatalf("import %s: %s", name, out)
		}
		f := strings.Fields(out)
		return f[len(f)-1]
	}
	round("policy-1", []string{"policy", "--root-key", e.p("root1.entry.json"), "--catalog-signer", e.p("cat1.entry.json"),
		"--job-key", e.p("job-entry.json"), "--server-tls-ca", e.p("pki/tls-ca.crt"), "--device-ca", e.p("pki/device-ca.crt")}, "root1")
	// Class lab: change tasks need an approval (Common 5.2, 8.1).
	os.WriteFile(e.p("lab-class.json"), []byte(labClass), 0o644)
	round("baseline-1", []string{"baseline", "--class", "lab=" + e.p("lab-class.json")}, "root1")
	manifest := `{"task_id":"lab.whoami","version":"1.0.0","name":"Who and where","description":"Reports the run's identity",
		"os":[{"family":"ubuntu","min_version":"22.04"}],"kind":"script","interpreter":"bash","run_as":"unprivileged",
		"params":{"greeting":{"type":"string","pattern":"[A-Za-z ]+","max_len":32,"default":"hello"}},
		"risk":"read-only","reboot":"never","network":"none","timeout_s":60,"output":{"format":"json"},"idempotent":true}`
	os.WriteFile(e.p("task.json"), []byte(manifest), 0o644)
	os.WriteFile(e.p("task.sh"), []byte("echo \"$MMP_P_GREETING from run $MMP_RUN_ID\"\nid -u\nprintf '{\"summary\":\"%s\",\"uid\":%d}' \"$MMP_P_GREETING\" \"$(id -u)\" > \"$MMP_RESULT\"\n"), 0o644)
	taskDigest := round("task", []string{"task", "--manifest", e.p("task.json"), "--body", e.p("task.sh")}, "cat1")
	os.WriteFile(e.p("touch.json"), []byte(`{"task_id":"lab.touch","version":"1.0.0","name":"Touch a marker","description":"A change task",
		"os":[{"family":"ubuntu","min_version":"22.04"}],"kind":"script","interpreter":"bash","run_as":"unprivileged","params":{},
		"risk":"change","reboot":"never","network":"none","timeout_s":60,"output":{"format":"text"},"body":"echo changed\n"}`), 0o644)
	touchDigest := round("task-touch", []string{"task", "--manifest", e.p("touch.json")}, "cat1")
	round("catalog-1", []string{"catalog", "--add", taskDigest, "--add", touchDigest}, "cat1")

	// Hardened mode: POLICY 2 moves to 2 of 3 trust roots and adds a second catalog signer. The draft goes from
	// signer to signer: root1 alone leaves it incomplete (the new roots need 2), root2 completes it.
	// N167: the root rotation exports the BASELINE companion for the same signing round.
	if out := e.run("mmp-admin", "export", "policy", "--config", e.cfg, "--out", e.p("policy-2.draft.json"), "--mode", "hardened",
		"--root-key", e.p("root2.entry.json"), "--root-key", e.p("root3.entry.json"), "--root-threshold", "2",
		"--catalog-signer", e.p("cat2.entry.json")); !strings.Contains(out, "policy-2-baseline.draft.json") || !strings.Contains(out, "SIGNING ROUND") {
		t.Fatalf("policy 2 export without its baseline companion:\n%s", out)
	}
	review := e.run("mmp-sign", "review", e.p("policy-2.draft.json"))
	for _, want := range []string{"mode           hardened   (CHANGED, was simple)", "root threshold 2 of 3", "+ ADDED   " + keyID["root2"], "SIGNING ROUND", "POLICY 2 + BASELINE 2"} {
		if !strings.Contains(review, want) {
			t.Fatalf("policy 2 review lacks %q:\n%s", want, review)
		}
	}
	// N160: the key store copy of the journal head is gone while the journal has entries: refused until confirmed;
	// the confirmation is journaled and the copy recreated.
	os.Remove(e.p("signer/keystore-LAB-FALLBACK.json"))
	if out, err := exec.Command(filepath.Join(e.bin, "mmp-sign"), "sign", "--yes", "--key", "file:"+e.p("root1.key"), e.p("policy-2.draft.json")).CombinedOutput(); err == nil ||
		!strings.Contains(string(out), "keystore_missing") {
		t.Fatalf("missing key store copy: %v\n%s", err, out)
	}
	if out := e.run("mmp-sign", "sign", "--yes", "--confirm-keystore-missing", "--key", "file:"+e.p("root1.key"), e.p("policy-2.draft.json")); !strings.Contains(out, "pass the draft to the next signer") {
		t.Fatalf("policy 2 after root1:\n%s", out)
	}
	if out, err := exec.Command(filepath.Join(e.bin, "mmp-admin"), "import", "--config", e.cfg, e.p("policy-2.env")).CombinedOutput(); err == nil ||
		!strings.Contains(string(out), "E_SIG_THRESHOLD") {
		t.Fatalf("incomplete policy 2 imported: %v %s", err, out)
	}
	if out := e.run("mmp-sign", "sign", "--yes", "--key", "file:"+e.p("root2.key"), e.p("policy-2.draft.json")); !strings.Contains(out, "ready for") {
		t.Fatalf("policy 2 after root2:\n%s", out)
	}
	// The BASELINE companion is judged under the round's POLICY 2: the new roots sign it, it imports right after.
	if out := e.run("mmp-sign", "review", e.p("policy-2-baseline.draft.json")); !strings.Contains(out, "judged under the round's POLICY 2") {
		t.Fatalf("baseline companion review:\n%s", out)
	}
	if out := e.run("mmp-sign", "sign", "--yes", "--key", "file:"+e.p("root1.key"), "--key", "file:"+e.p("root2.key"), e.p("policy-2-baseline.draft.json")); !strings.Contains(out, "ready for") {
		t.Fatalf("baseline companion:\n%s", out)
	}
	e.run("mmp-admin", "import", "--config", e.cfg, e.p("policy-2.env"))
	e.run("mmp-admin", "import", "--config", e.cfg, e.p("policy-2-baseline.env"))

	// An ordinary revocation, journaled. Then the journal is cut short (a stale backup): the key store copy refuses
	// it (journal_rolled_back); a confirmed restore still lacks seq 1, which this signer signed (journal_missing).
	round("revocation-1", []string{"revocation", "--item", "task_id:lab.never", "--reason", "e2e"}, "cat1")
	e.run("mmp-admin", "export", "revocation", "--config", e.cfg, "--out", e.p("revocation-2.draft.json"), "--item", "task_id:lab.never2", "--reason", "e2e")
	jpath := e.p("signer/journal/" + inst + "/journal.jsonl")
	saved, _ := os.ReadFile(jpath)
	os.WriteFile(jpath, nil, 0o600)
	for _, c := range []struct{ flag, want string }{{"--yes", "journal_rolled_back"}, {"--confirm-restore", "journal_missing"}} {
		out, err := exec.Command(filepath.Join(e.bin, "mmp-sign"), "sign", "--yes", c.flag, "--key", "file:"+e.p("cat1.key"), e.p("revocation-2.draft.json")).CombinedOutput()
		if err == nil || !strings.Contains(string(out), c.want) {
			t.Fatalf("cut journal, %s: %v\n%s", c.flag, err, out)
		}
	}
	os.WriteFile(jpath, saved, 0o600)
	e.run("mmp-sign", "sign", "--yes", "--key", "file:"+e.p("cat1.key"), e.p("revocation-2.draft.json"))
	e.run("mmp-admin", "import", "--config", e.cfg, e.p("revocation-2.env"))
	// N157: every signed object is in the one journal chain, with the confirmation.
	jb, _ := os.ReadFile(jpath)
	var kinds []string
	for _, l := range strings.Split(strings.TrimSpace(string(jb)), "\n") {
		var ent struct{ Kind, Ref string }
		json.Unmarshal([]byte(l), &ent)
		kinds = append(kinds, ent.Kind+":"+strings.SplitN(ent.Ref, "@", 2)[0])
	}
	if got := strings.Join(kinds, " "); got != "policy:1 baseline:1 task:lab.whoami task:lab.touch catalog:1 confirm:keystore_missing policy:2 baseline:2 revocation:1 revocation:2" {
		t.Fatalf("journal: %s", got)
	}
	// N158: an unconfigured mmp-sign refuses everything but the bootstrap POLICY.
	e.run("mmp-admin", "export", "catalog", "--config", e.cfg, "--out", e.p("catalog-x.draft.json"))
	unconf := exec.Command(filepath.Join(e.bin, "mmp-sign"), "sign", "--yes", "--key", "file:"+e.p("cat1.key"), e.p("catalog-x.draft.json"))
	unconf.Env = append(os.Environ(), "MMP_SIGN_HOME="+e.p("unconfigured"))
	if out, err := unconf.CombinedOutput(); err == nil || !strings.Contains(string(out), "not configured") {
		t.Fatalf("unconfigured signer: %v\n%s", err, out)
	}
	// N258: journal verify passes on an intact journal, and every run left a line about the key store copy.
	if out := e.run("mmp-sign", "journal", "verify"); !strings.Contains(out, "result       OK") || !strings.Contains(out, "present") {
		t.Fatalf("journal verify:\n%s", out)
	}
	if lb, err := os.ReadFile(filepath.Join(e.p("signer"), "mmp-sign.log")); err != nil || !strings.Contains(string(lb), "sign: key store copy present") {
		t.Fatalf("mmp-sign.log: %v\n%s", err, lb)
	}
	e.run("mmp-sign", "export-history", "--out", e.p("history.json"))
	var hist []json.RawMessage
	hb, _ := os.ReadFile(e.p("history.json"))
	if json.Unmarshal(hb, &hist); len(hist) != 2 {
		t.Fatalf("export-history: %d envelopes", len(hist))
	}

	// Start the server (agent API and admin API) and its worker.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := exec.CommandContext(ctx, filepath.Join(e.bin, "mmp-server"), "serve", "--config", e.cfg)
	srv.Stderr = os.Stderr
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	worker := exec.CommandContext(ctx, filepath.Join(e.bin, "mmp-server"), "worker", "--config", e.cfg)
	worker.Stderr = os.Stderr
	if err := worker.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); srv.Wait(); worker.Wait() }()

	// Slice 2b: approvers. Users with roles, a one-time registration code each, mmp-approve registers a credential
	// (packed attestation from the test authenticator), and a POLICY round makes the keys approvers (LLD Server 8.4).
	approveHome := map[string]string{}
	approverKey := map[string]string{}
	for _, u := range []struct{ name, roles string }{{"alice", "approver,operator"}, {"bob", "approver"}} {
		args := []string{"user", "add", "--config", e.cfg, "--name", u.name}
		for _, r := range strings.Split(u.roles, ",") {
			args = append(args, "--role", r)
		}
		out := e.run("mmp-admin", args...)
		uid := strings.Fields(out)[1]
		out = e.run("mmp-admin", "user", "registration-code", "--config", e.cfg, "--name", u.name)
		code := strings.TrimSpace(out[strings.LastIndex(strings.TrimSpace(out), "\n")+1:])
		approveHome[u.name] = e.p("approve-" + u.name)
		e.run("mmp-approve", "init", "--home", approveHome[u.name], "--server", fmt.Sprintf("https://localhost:%d", adminPort),
			"--server-name", "localhost", "--tls-ca", e.p("pki/tls-ca.crt"), "--trust", e.p("trust.json"), "--user", u.name,
			"--backend", "soft", "--soft-file", "authenticator.json")
		reg := exec.Command(filepath.Join(e.bin, "mmp-approve"), "register", "--home", approveHome[u.name], "--code", code, "--user-id", uid)
		reg.Env = append(os.Environ(), "MMP_APPROVE_SOFT_ATTESTATION=packed")
		ro, err := reg.CombinedOutput()
		if err != nil || !strings.Contains(string(ro), "device_bound true") {
			t.Fatalf("register %s: %v\n%s", u.name, err, ro)
		}
		approverKey[u.name] = "wa:" + strings.Fields(strings.SplitN(string(ro), "credential wa:", 2)[1])[0]
	}
	// POLICY 3 is signed by 2 of the 3 roots (hardened roots since POLICY 2).
	round("policy-3", []string{"policy", "--approver-credential", approverKey["alice"] + "=approve,request,device_record",
		"--approver-credential", approverKey["bob"] + "=approve,request"}, "root1", "root2")
	if out := e.run("mmp-admin", "user", "list", "--config", e.cfg); strings.Count(out, "active in POLICY 3") != 2 {
		t.Fatalf("approver credentials not active:\n%s", out)
	}
	// Approver-removal safety net: removing both approvers is refused before a draft is written, naming who they are.
	xcmd := exec.Command(filepath.Join(e.bin, "mmp-admin"), "export", "policy", "--config", e.cfg, "--out", e.p("policy-x.draft.json"),
		"--remove-key", approverKey["alice"], "--remove-key", approverKey["bob"])
	if out, err := xcmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "no approver can approve jobs") ||
		!strings.Contains(string(out), `approver "alice" (user `) || !strings.Contains(string(out), "--allow-no-approvers") {
		t.Fatalf("export removing every approver: %v\n%s", err, out)
	}
	if _, err := os.Stat(e.p("policy-x.draft.json")); err == nil {
		t.Fatal("a refused export wrote its draft")
	}
	approve := func(user string, args ...string) (string, error) {
		cmd := exec.Command(filepath.Join(e.bin, "mmp-approve"), append([]string{args[0], "--home", approveHome[user]}, args[1:]...)...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	// Client side, in this process: the executor creates its key; the agent enrolls with a token (LLD Client 3,
	// Server 5.1), an admin approves, an approver signs the record, and the agent gets its certificate.
	tf, err := trust.Load(e.p("trust.json"))
	if err != nil {
		t.Fatal(err)
	}
	logger := log.New(os.Stderr, "e2e client: ", log.Lmicroseconds)
	x, err := executor.New(e.p("executor"), e.p("executor/executor.key"), tf, &stub.Runner{Dir: e.p("runs")}, logger)
	if err != nil {
		t.Fatal(err)
	}
	defer x.Store.Close()
	if err := x.Start(ctx); err != nil {
		t.Fatal(err)
	}
	sock := e.p("executor.sock")
	is := &ipcsrv.Server{Path: sock, AgentUID: os.Getuid(), GID: -1, Handle: x.Handle, Rejected: x.IPCRejected, Log: logger}
	go is.Serve(ctx)
	ipcc := &agent.IPC{Path: sock, ExecutorUID: os.Getuid()}
	eh := &enrollHarness{e: e, tf: tf, enrollPort: enrollPort, approve: approve, ipc: ipcc, logger: logger, ctx: ctx}
	en := enrollE2E(t, eh)
	deviceID, id := en.deviceID, en.id
	ag := &agent.Agent{Trust: tf, ID: id, IPC: ipcc, Log: logger, HeartbeatEvery: 2 * time.Second, OutboxIdle: 300 * time.Millisecond,
		Dir: e.p("agent"), RenewAfter: 5*time.Minute + 20*time.Second, RenewCheck: 3 * time.Second} // not_before is now − 5 min: renews every ~20 s
	go ag.Run(ctx)

	// N183: the approved device's first job runs within seconds of the record's signature.
	out := e.run("mmp-admin", "job", "create", "--config", e.cfg, "--device", deviceID, "--task", taskDigest, "--param", "greeting=Hej")
	first := strings.Fields(out)[1]
	for time.Now().Before(en.signedAt.Add(30*time.Second)) && !strings.Contains(e.run("mmp-admin", "job", "show", "--config", e.cfg, first), "state finished") {
		time.Sleep(200 * time.Millisecond)
	}
	if d := time.Since(en.signedAt); d > 15*time.Second {
		t.Fatalf("first job finished %s after the record's signature (N183)", d)
	} else {
		t.Logf("first job finished %s after the record's signature", d.Round(time.Millisecond))
	}

	// An admin creates the job; the rest happens on its own.
	out = e.run("mmp-admin", "job", "create", "--config", e.cfg, "--device", deviceID, "--task", taskDigest, "--param", "greeting=Hej")
	jobID := strings.Fields(out)[1]
	t.Logf("job %s for device %s", jobID, deviceID)
	var show string
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		show = e.run("mmp-admin", "job", "show", "--config", e.cfg, jobID)
		if strings.Contains(show, "state finished") || strings.Contains(show, "state failed") || strings.Contains(show, "state refused") {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Logf("mmp-admin job show:\n%s", show)
	for _, want := range []string{"state finished", "RESULT queued", "RESULT finished", "exit 0", "Hej from run", `"summary":"Hej"`, "structured (valid true)", "reboot_required false"} {
		if !strings.Contains(show, want) {
			t.Errorf("job show lacks %q", want)
		}
	}

	// Approvals (slice 2b). A change task on class lab needs an approval: the job waits, and isn't delivered.
	waitState := func(jobID string, states ...string) string {
		t.Helper()
		var show string
		deadline := time.Now().Add(60 * time.Second)
		for time.Now().Before(deadline) {
			show = e.run("mmp-admin", "job", "show", "--config", e.cfg, jobID)
			for _, s := range states {
				if strings.Contains(show, "state "+s) {
					return show
				}
			}
			time.Sleep(300 * time.Millisecond)
		}
		t.Fatalf("job %s never reached %v:\n%s", jobID, states, show)
		return ""
	}
	out = e.run("mmp-admin", "job", "create", "--config", e.cfg, "--device", deviceID, "--task", touchDigest)
	if !strings.Contains(out, "(awaiting_approval)") {
		t.Fatalf("change job: %s", out)
	}
	changeJob, changeDigest := strings.Fields(out)[1], strings.Fields(out)[len(strings.Fields(out))-1]
	time.Sleep(2 * time.Second)
	if show := e.run("mmp-admin", "job", "show", "--config", e.cfg, changeJob); !strings.Contains(show, "state awaiting_approval") {
		t.Fatalf("a job awaiting approval moved on:\n%s", show)
	}
	// Forced onto the device without its approval (a compromised server), the executor refuses it: E_APPROVAL_MISSING.
	out = e.run("mmp-admin", "job", "create", "--config", e.cfg, "--device", deviceID, "--task", touchDigest)
	forcedJob := strings.Fields(out)[1]
	dbx, _ := sql.Open("mysql", base+dbName)
	defer dbx.Close()
	dbx.Exec("UPDATE jobs SET state = 'ready' WHERE job_id = ?", forcedJob)
	dbx.Exec("INSERT INTO change_log (scope, device_id, kind, created_at) VALUES ('device', ?, 'job', NOW(6))", deviceID)
	if show := waitState(forcedJob, "refused"); !strings.Contains(show, "refusal E_APPROVAL_MISSING") {
		t.Fatalf("job without approval:\n%s", show)
	}

	// T133 (R215): alice's sign-in assertion, wrapped as an APPROVAL of the change job, is refused by the server.
	var sess struct {
		Session string `json:"session"`
		UserID  string `json:"user_id"`
	}
	if out, err := approve("alice", "list"); err != nil || !strings.Contains(out, changeJob) {
		t.Fatalf("mmp-approve list: %v\n%s", err, out)
	}
	sb, _ := os.ReadFile(filepath.Join(approveHome["alice"], "session.json"))
	json.Unmarshal(sb, &sess)
	soft, err := testauthn.Load(filepath.Join(approveHome["alice"], "authenticator.json"))
	if err != nil {
		t.Fatal(err)
	}
	ch, _ := webauthn.LoginChallenge(make([]byte, 32), "localhost")
	login, _ := soft.Assert("localhost", testauthn.NativeOrigin, ch[:])
	fake, _ := envelope.New("APPROVAL", 1, inst, payload.Approval{ApprovalID: ids.NewUUIDv7(), Role: "approve",
		Subject: payload.ApprovalSubject{JobDigest: changeDigest}, UserID: sess.UserID, CreatedAt: time.Now().Unix(), ExpiresAt: time.Now().Unix() + 3600})
	fake.Sigs = []envelope.Sig{login}
	fb, _ := fake.JSON()
	if code, body := adminPost(t, e.p("pki/tls-ca.crt"), fmt.Sprintf("https://localhost:%d/admin/v1/approvals", adminPort), sess.Session, fb); code != 422 ||
		!strings.Contains(body, "E_APPROVAL_INVALID") {
		t.Fatalf("sign-in assertion as approval: %d %s", code, body)
	}

	// alice approves through mmp-approve; the job runs with its approval.
	if out, err := approve("alice", "approve", "--yes", changeJob); err != nil || !strings.Contains(out, "approvals complete, 1 job(s) ready") ||
		!strings.Contains(out, "TASK lab.touch 1.0.0") {
		t.Fatalf("approve: %v\n%s", err, out)
	}
	if show := waitState(changeJob, "finished", "failed", "refused"); !strings.Contains(show, "state finished") {
		t.Fatalf("approved job:\n%s", show)
	}

	// Slice 4: the rollout engine, with stubbed Windows devices and a wua.install task (LLD Server 9.2).
	os.WriteFile(e.p("wua.json"), []byte(wuaManifest), 0o644)
	wuaDigest := round("task-wua", []string{"task", "--manifest", e.p("wua.json")}, "cat1")
	os.WriteFile(e.p("reboot.json"), []byte(rebootManifest), 0o644)
	rebootDigest := round("task-reboot", []string{"task", "--manifest", e.p("reboot.json")}, "cat1")
	round("catalog-2", []string{"catalog", "--add", wuaDigest, "--add", rebootDigest}, "cat1")
	adminAPI := func(method, path string, body []byte) (int, string) {
		approve("alice", "list") // a fresh session
		sb, _ := os.ReadFile(filepath.Join(approveHome["alice"], "session.json"))
		var se struct {
			Session string `json:"session"`
		}
		json.Unmarshal(sb, &se)
		return adminDo(t, e.p("pki/tls-ca.crt"), method, fmt.Sprintf("https://localhost:%d/admin/v1/%s", adminPort, path), se.Session, body)
	}
	// Enrollment tokens and the pending view through the admin API need manage-devices (8.2): refused for alice
	// (approver, operator) until she has the admin role.
	if code, body := adminAPI("GET", "enrollment-tokens", nil); code != 403 {
		t.Fatalf("tokens without manage-devices: %d %s", code, body)
	}
	e.run("mmp-admin", "user", "role", "--config", e.cfg, "--name", "alice", "--role", "admin")
	code, body := adminAPI("POST", "enrollment-tokens", []byte(`{"expires_s":600,"classes":["lab"],"note":"api"}`))
	var apiTok struct {
		Token string `json:"token"`
	}
	if json.Unmarshal([]byte(body), &apiTok); code != 201 || len(apiTok.Token) != 43 {
		t.Fatalf("POST enrollment-tokens: %d %s", code, body)
	}
	if code, body := adminAPI("GET", "enrollments?state=all", nil); code != 200 || !strings.Contains(body, "e2e-client") {
		t.Fatalf("GET enrollments: %d %s", code, body)
	}
	if code, body := adminAPI("POST", "enrollments/01928f3e-0000-7000-8000-0000000000ee/approve", nil); code != 404 {
		t.Fatalf("approve an unknown enrollment: %d %s", code, body)
	}
	// Slice 7: client.update. Two packages go to the artifact store; their client.update TASKs come from mmp-admin
	// export client-update and are signed like any task.
	pkgLinux, pkgWin := e.p("mmp-client_0.14.1_amd64.deb"), e.p("mmp-client-0.14.1-x64.msi")
	os.WriteFile(pkgLinux, []byte("e2e stand-in for the 0.14.1 deb"), 0o644)
	os.WriteFile(pkgWin, []byte("e2e stand-in for the 0.14.1 msi"), 0o644)
	sumOf := func(out string) string { return strings.TrimPrefix(strings.Fields(out)[1], "sha256:") }
	linuxSum := sumOf(e.run("mmp-admin", "artifact", "upload", "--config", e.cfg, pkgLinux))
	winSum := sumOf(e.run("mmp-admin", "artifact", "upload", "--config", e.cfg, pkgWin))
	if out := e.run("mmp-admin", "artifact", "list", "--config", e.cfg); !strings.Contains(out, linuxSum) || !strings.Contains(out, "mmp-client-0.14.1-x64.msi") {
		t.Fatalf("artifact list:\n%s", out)
	}
	updLinux := round("task-update-linux", []string{"client-update", "--artifact", linuxSum, "--version", "0.14.1", "--security-version", "1",
		"--os", "ubuntu=22.04", "--task-id", "mmp.client-update.linux"}, "cat1")
	updWin := round("task-update-win", []string{"client-update", "--artifact", "sha256:" + winSum, "--version", "0.14.1", "--security-version", "1",
		"--os", "windows=10.0", "--task-id", "mmp.client-update.windows"}, "cat1")
	round("catalog-3", []string{"catalog", "--add", updLinux, "--add", updWin}, "cat1")
	clientUpdateE2E(t, e, x, tf, deviceID, updLinux, linuxSum, pkgLinux, approve, waitState)

	rolloutE2E(t, &rolloutHarness{e: e, tf: tf, inst: inst, port: port, db: dbx, approve: approve, admin: adminAPI, enroll: eh,
		updateDigest: updWin, updateSum: winSum}, wuaDigest, rebootDigest)

	// Hardened approvals (POLICY 4): requester and a different approver, mmp-approve only.
	round("policy-4", []string{"policy", "--require-distinct-approver", "--client-only-approvals"}, "root1", "root2")
	var heldP string
	deadline = time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) && !strings.Contains(heldP, `"policy": 4`) && !strings.Contains(heldP, `"policy":4`) {
		time.Sleep(300 * time.Millisecond)
		dbx.QueryRow("SELECT COALESCE(held, '') FROM devices WHERE device_id = ?", deviceID).Scan(&heldP)
	}
	out = e.run("mmp-admin", "job", "create", "--config", e.cfg, "--device", deviceID, "--task", touchDigest)
	hardJob := strings.Fields(out)[1]
	if out, err := approve("alice", "approve", "--yes", "--role", "request", hardJob); err != nil || !strings.Contains(out, "still waiting: E_APPROVAL_MISSING") {
		t.Fatalf("request: %v\n%s", err, out)
	}
	if out, err := approve("alice", "approve", "--yes", hardJob); err == nil || !strings.Contains(out, "E_SAME_APPROVER") {
		t.Fatalf("same approver twice: %v\n%s", err, out)
	}
	if out, err := approve("bob", "approve", "--yes", hardJob); err != nil || !strings.Contains(out, "approvals complete") {
		t.Fatalf("bob approves: %v\n%s", err, out)
	}
	if show := waitState(hardJob, "finished", "failed", "refused"); !strings.Contains(show, "state finished") {
		t.Fatalf("hardened job:\n%s", show)
	}

	standingE2E(t, e, round, approve, x, dbx, deviceID, touchDigest, approverKey, waitState)
	cancelE2E(t, e, dbx, deviceID, taskDigest, touchDigest, waitState)

	// The database side: both RESULTs stored verbatim, the device's STATUS ingested with its held versions.
	d, _ := sql.Open("mysql", base+dbName)
	defer d.Close()
	var results, statuses int
	var held string
	d.QueryRow("SELECT COUNT(*) FROM job_results WHERE job_id = ?", jobID).Scan(&results)
	deadline = time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) && statuses == 0 {
		d.QueryRow("SELECT COUNT(*) FROM status_reports WHERE device_id = ?", deviceID).Scan(&statuses)
		time.Sleep(200 * time.Millisecond)
	}
	d.QueryRow("SELECT COALESCE(held, '') FROM devices WHERE device_id = ?", deviceID).Scan(&held)
	if results != 2 || statuses == 0 || !strings.Contains(held, `"policy": 5`) && !strings.Contains(held, `"policy":5`) { // POLICY 5: standingE2E
		t.Fatalf("db: %d results, %d statuses, held %s", results, statuses, held)
	}
	// The outbox is empty once the server has acked (D23).
	got, _ := x.Handle(ctx, "get_outbox", json.RawMessage(`{"since_seq":0,"max_items":10,"max_bytes":1000000}`))
	if b, _ := json.Marshal(got); strings.Contains(string(b), "outbox_seq") {
		t.Fatalf("outbox not drained: %s", b)
	}
	// N145: a JOB signed by a key the device's POLICY doesn't list (a compromised or confused server, T1/T32 class)
	// is put straight into the jobs table. The executor refuses it at intake (E_SIG_JOB) without a RESULT, reports its
	// digest in STATUS.intake_rejected, and the server moves it to refused and raises job_rejected_by_device.
	_, rogue, _ := ed25519.GenerateKey(nil)
	now := time.Now().Unix()
	fj := payload.Job{JobID: ids.NewUUIDv7(), DeviceID: deviceID, TaskDigest: taskDigest, Params: map[string]any{},
		IssuedAt: now, NotBefore: now, NotAfter: now + 3600, PolicyVersion: 4, Authorization: payload.Authorization{Mode: "none"}}
	fe, err := envelope.New("JOB", 1, inst, fj)
	if err != nil {
		t.Fatal(err)
	}
	if err := signer.SignEnvelope(fe, signer.Ed25519(rogue)); err != nil {
		t.Fatal(err)
	}
	fenv, _ := fe.JSON()
	fo, _, err := envelope.Open(fenv, inst)
	if err != nil {
		t.Fatal(err)
	}
	fdig := fo.DigestString()
	if _, err := d.Exec(`INSERT INTO jobs (job_id, device_id, task_digest, params, mode, not_before, not_after, timeout_s, state,
		digest, envelope, origin, origin_ref, created_by, created_at) VALUES (?, ?, ?, '{}', 'none', ?, ?, 60, 'ready', ?, ?,
		'user', 'request:forged', 'e2e-forger', NOW(6))`, fj.JobID, deviceID, taskDigest, fj.NotBefore, fj.NotAfter, fdig, fenv); err != nil {
		t.Fatal(err)
	}
	d.Exec("INSERT INTO change_log (scope, device_id, kind, created_at) VALUES ('device', ?, 'job', NOW(6))", deviceID)
	var fstate, fcode string
	var alertsN int
	deadline = time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) && fstate != "refused" {
		time.Sleep(300 * time.Millisecond)
		d.QueryRow("SELECT state, COALESCE(refusal_code, '') FROM jobs WHERE job_id = ?", fj.JobID).Scan(&fstate, &fcode)
	}
	d.QueryRow("SELECT COUNT(*) FROM alerts WHERE kind = 'job_rejected_by_device' AND object_ref = ?", fj.JobID).Scan(&alertsN)
	var fres int
	d.QueryRow("SELECT COUNT(*) FROM job_results WHERE job_id = ?", fj.JobID).Scan(&fres)
	t.Logf("forged job %s: state %s, refusal %s, %d alerts, %d RESULTs", fj.JobID, fstate, fcode, alertsN, fres)
	if fstate != "refused" || fcode != "E_SIG_JOB" || alertsN != 1 || fres != 0 {
		t.Fatalf("forged job: state %q code %q alerts %d results %d", fstate, fcode, alertsN, fres)
	}

	// Renewal (5.2, D22): the agent renewed about every 20 s while everything above ran. One certificate active, the
	// renewed-away ones revoked, at most one pending; the agent still works with the newest.
	var active, revoked, renewed, pending int
	d.QueryRow(`SELECT COALESCE(SUM(state = 'active'), 0), COALESCE(SUM(state = 'revoked'), 0), COALESCE(SUM(source = 'renew'), 0),
		COALESCE(SUM(state = 'pending'), 0) FROM device_certs WHERE device_id = ?`, deviceID).Scan(&active, &revoked, &renewed, &pending)
	t.Logf("device certificates: %d active, %d revoked, %d pending, %d from renewal", active, revoked, pending, renewed)
	if active != 1 || renewed < 1 || revoked < 1 || pending > 1 {
		t.Fatalf("renewal: %d active, %d revoked, %d pending, %d renewed", active, revoked, pending, renewed)
	}
	var auditN int
	d.QueryRow("SELECT COUNT(*) FROM audit_log WHERE object_ref = ?", jobID).Scan(&auditN)
	if auditN < 3 { // created, queued, finished
		t.Fatalf("audit events for the job: %d", auditN)
	}

	settingsE2E(t, e, round, x, "cat1")
	logsE2E(t, e, x, deviceID)
	recoveryE2E(t, e, round, x, dbx, base+dbName, deviceID, taskDigest, &rolloutHarness{e: e, tf: tf, inst: inst, port: port, db: dbx,
		approve: approve, admin: adminAPI, enroll: eh})

	revocationE2E(t, &revocationHarness{e: e, round: round, db: dbx, deviceID: deviceID, task: taskDigest, keyID: keyID, logger: logger,
		rollout: &rolloutHarness{e: e, tf: tf, inst: inst, port: port, db: dbx, approve: approve, admin: adminAPI, enroll: eh}})
}

// wuaManifest is the built-in wua.install task (LLD Client 8.5) for the rollout run.
const wuaManifest = `{"task_id":"lab.wua.install","version":"1.0.0","name":"Install Windows updates","description":"wua.install",
	"os":[{"family":"windows","min_version":"10.0"}],"kind":"builtin","action":"wua.install",
	"params":{"kbs":{"type":"string_list","items":{"type":"string","pattern":"KB[0-9]{6,8}","max_len":10},"max_items":100},
	"all_security":{"type":"bool","default":false}},"risk":"privileged","reboot":"may","network":"none","timeout_s":7200,
	"output":{"format":"json"},"idempotent":false}`

// rebootManifest is the built-in system.reboot task (LLD Client 8.8; risk change, Common 7.2).
const rebootManifest = `{"task_id":"lab.reboot","version":"1.0.0","name":"Restart the computer","description":"system.reboot",
	"os":[{"family":"windows","min_version":"10.0"},{"family":"ubuntu","min_version":"22.04"}],"kind":"builtin","action":"system.reboot",
	"params":{},"risk":"change","reboot":"always","network":"none","timeout_s":3600,"output":{"format":"json"},"idempotent":false}`

// labClass is the lab class baseline with approval_required_for_change (Common 5.2).
const labClass = `{"allow_standing_approvals":false,"allowed_update_sources":["respect"],"approval_required_for_change":true,` +
	`"buffer":{"max_age_s":604800,"max_bytes":104857600},"collector_limits":{"health":{"max_interval_s":3600,"min_interval_s":60},` +
	`"inventory":{"max_interval_s":86400,"min_interval_s":300},"logs":{"max_interval_s":3600,"min_interval_s":60}},"enforce_windows":false,` +
	`"maintenance_windows":[{"days":["mon","tue","wed","thu","fri","sat","sun"],"end":"23:59","id":"always","start":"00:00","tz":"UTC"}],` +
	`"max_advance_s":259200,"max_validity_s":{"default":86400,"privileged":86400},"reboot_windows":[],"start_margin_s":{}}`

// adminPost posts body to the admin API with a bearer session, the server CA pinned.
func adminPost(t *testing.T, caFile, url, session string, body []byte) (int, string) {
	return adminDo(t, caFile, "POST", url, session, body)
}

func adminDo(t *testing.T, caFile, method, url, session string, body []byte) (int, string) {
	pem, _ := os.ReadFile(caFile)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	req, _ := http.NewRequest(method, url, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+session)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// e2eAccounts creates the run-time, retention and migration accounts for dbName (dropped when the test ends) and
// returns their DSNs and names: [app DSN, retention DSN, migrate DSN, migrate name, app name, retention name].
func e2eAccounts(t *testing.T, admin *sql.DB, base, dbName string) ([6]string, error) {
	var out [6]string
	n := time.Now().UnixNano() % 1e9
	pw := fmt.Sprintf("e2e-%d", time.Now().UnixNano()) // test only
	names := [3]string{fmt.Sprintf("e2ea%d", n), fmt.Sprintf("e2er%d", n), fmt.Sprintf("e2em%d", n)}
	for _, u := range names {
		if _, err := admin.Exec("CREATE USER '" + u + "'@'%' IDENTIFIED BY '" + pw + "'"); err != nil {
			return out, err
		}
		u := u
		t.Cleanup(func() { admin.Exec("DROP USER '" + u + "'@'%'") })
	}
	at := base[strings.Index(base, "@"):]
	for i, u := range names {
		out[i] = u + ":" + pw + at + dbName
	}
	out[3], out[4], out[5] = names[2], names[0], names[1]
	return out, nil
}
