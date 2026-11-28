// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows

package executor

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"log"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mmp/client/run/stub"
	"mmp/client/trust"
	"mmp/common/canon"
	"mmp/common/devtrust"
	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/ipc"
	"mmp/common/payload"
	"mmp/common/refusal"
	"mmp/common/semantic"
)

const inst = "01928f3e-0000-7000-8000-0000000000aa"

type rig struct {
	t      *testing.T
	x      *Executor
	keys   *devtrust.Keys
	jobKey ed25519.PrivateKey
	device string
	ctx    context.Context
	cancel context.CancelFunc
	dir    string
	tf     *trust.File
}

func selfSignedDER(t *testing.T) []byte {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"}, NotBefore: time.Now(),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func newRig(t *testing.T) *rig {
	t.Helper()
	keys, _ := devtrust.New(inst, "mmp.example.test")
	_, jk, _ := ed25519.GenerateKey(rand.Reader)
	ca := selfSignedDER(t)
	pin, _ := devtrust.TLSCA(ca)
	tf := &trust.File{InstallationID: inst, TrustRootKeyIDs: []string{keys.RootKeyID()}, ServerTLSCA: pin, ServerName: "mmp.example.test", AgentURL: "https://mmp.example.test:8445/v1/"}
	dir := t.TempDir()
	x, err := New(filepath.Join(dir, "state"), filepath.Join(dir, "executor.key"), tf, &stub.Runner{Dir: filepath.Join(dir, "runs")}, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { x.Store.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	x.NoCollectors = true // these tests read the outbox as RESULTs; package collect has its own test
	if err := x.Start(ctx); err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, x: x, keys: keys, jobKey: jk, device: ids.NewUUIDv7(), ctx: ctx, cancel: cancel, dir: dir, tf: tf}
	now := time.Now().Unix()
	pub := jk.Public().(ed25519.PublicKey)
	pol, err := keys.Policy(devtrust.PolicyOpts{Version: 1, CreatedAt: now - 60, ServerTLSCAs: [][]byte{ca},
		JobKeys: []payload.JobKey{{KeyID: ids.Ed25519KeyID(pub), Alg: "ed25519", Pub: envelope.B64.EncodeToString(pub), NotBefore: now - 3600, NotAfter: now + 86400}}})
	if err != nil {
		t.Fatal(err)
	}
	if resp := r.install(pol); !resp.Installed || len(resp.ServerTLSCAs) != 1 {
		t.Fatalf("policy: %+v", resp)
	}
	// Before a DEVICE_RECORD, the executor has no device: STATUS isn't available and jobs are refused (E_DEVICE).
	if _, err := x.Handle(ctx, ipc.OpStatus, json.RawMessage(`{}`)); err == nil {
		t.Fatal("STATUS without a device record")
	}
	bl, _ := keys.Baseline(1, now-60, map[string]payload.ClassBaseline{"lab": devtrust.DefaultClass()})
	rec, _ := keys.DeviceRecord(payload.DeviceRecord{DeviceID: r.device, RecordVersion: 1, Classes: []string{"lab"},
		ExecutorKey: x.Key.Public(), OSFamily: "ubuntu", EnrolledAt: now - 60})
	for _, env := range [][]byte{bl, rec} {
		if resp := r.install(env); !resp.Installed {
			t.Fatalf("install: %+v", resp)
		}
	}
	return r
}

func (r *rig) install(env []byte) *ipc.InstallObjectResp {
	r.t.Helper()
	body, _ := json.Marshal(ipc.InstallObjectReq{Envelope: env})
	out, err := r.x.Handle(r.ctx, ipc.OpInstallObject, body)
	if err != nil {
		r.t.Fatal(err)
	}
	return out.(*ipc.InstallObjectResp)
}

func script(id, body, format string, timeout int64) payload.Task {
	return payload.Task{TaskID: id, Version: "1.0.0", Name: id, OS: []payload.TaskOS{{Family: "ubuntu", MinVersion: "1"}},
		Kind: "script", Interpreter: "bash", Body: body, RunAs: "unprivileged", Risk: "read-only", Reboot: "never",
		Network: "none", TimeoutS: timeout, Output: payload.TaskOutput{Format: format}, Params: map[string]payload.ParamSpec{}}
}

// catalog signs tasks and a catalog generation and installs header first, then items (Common 10.1, V1).
func (r *rig) catalog(gen int64, tasks ...payload.Task) []string {
	r.t.Helper()
	var envs [][]byte
	var digests []string
	for _, t := range tasks {
		env, d, err := r.keys.Task(t)
		if err != nil {
			r.t.Fatal(err)
		}
		envs, digests = append(envs, env), append(digests, d)
	}
	cat, _ := r.keys.Catalog(gen, time.Now().Unix()-30, digests)
	if resp := r.install(cat); !resp.Installed {
		r.t.Fatalf("catalog: %+v", resp)
	}
	for _, e := range envs {
		if resp := r.install(e); !resp.Installed {
			r.t.Fatalf("task: %+v", resp)
		}
	}
	return digests
}

func (r *rig) job(taskDigest string, edit func(*payload.Job)) ([]byte, payload.Job) {
	now := time.Now().Unix()
	j := payload.Job{JobID: ids.NewUUIDv7(), DeviceID: r.device, TaskDigest: taskDigest, Params: map[string]any{},
		IssuedAt: now - 5, NotBefore: now - 5, NotAfter: now + 600, PolicyVersion: 1, Authorization: payload.Authorization{Mode: "none"}}
	if edit != nil {
		edit(&j)
	}
	env, err := devtrust.Sign("JOB", inst, j, r.jobKey)
	if err != nil {
		r.t.Fatal(err)
	}
	return env, j
}

func (r *rig) status() payload.Status {
	r.t.Helper()
	out, err := r.x.Handle(r.ctx, ipc.OpStatus, json.RawMessage(`{}`))
	if err != nil {
		r.t.Fatal(err)
	}
	o, _, _ := envelope.Open(out.(json.RawMessage), inst)
	if code, path, err := semantic.Validate("STATUS", o.PayloadBytes); code != refusal.OK {
		r.t.Fatal(code, path, err)
	}
	var s payload.Status
	if err := canon.Decode(o.PayloadBytes, &s); err != nil {
		r.t.Fatal(err)
	}
	return s
}

func (r *rig) submit(env []byte) *ipc.SubmitJobResp {
	r.t.Helper()
	body, _ := json.Marshal(ipc.SubmitJobReq{Job: env, Approvals: []json.RawMessage{}})
	out, err := r.x.Handle(r.ctx, ipc.OpSubmitJob, body)
	if err != nil {
		r.t.Fatal(err)
	}
	return out.(*ipc.SubmitJobResp)
}

// results returns the verified RESULT payloads in the outbox for a job, waiting until one has state final.
func (r *rig) results(jobID, final string) []payload.Result {
	r.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		out, err := r.x.Handle(r.ctx, ipc.OpGetOutbox, json.RawMessage(`{"since_seq":0,"max_items":100,"max_bytes":16000000}`))
		if err != nil {
			r.t.Fatal(err)
		}
		var list []payload.Result
		done := false
		for _, it := range out.(*ipc.GetOutboxResp).Items {
			o, code, err := envelope.Open(it.Envelope, inst)
			if code != refusal.OK {
				r.t.Fatal(code, err)
			}
			pub, _ := envelope.B64.DecodeString(r.x.Key.Public().Pub)
			if len(o.ValidKeys(map[string]envelope.Key{r.x.Key.Public().KeyID: {ID: r.x.Key.Public().KeyID, Alg: "ed25519", Ed: pub}})) != 1 {
				r.t.Fatal("RESULT not signed by the executor key")
			}
			if code, path, err := semantic.Validate("RESULT", o.PayloadBytes); code != refusal.OK {
				r.t.Fatalf("RESULT invalid: %s %s %v\n%s", code, path, err, o.PayloadBytes)
			}
			var p payload.Result
			canon.Decode(o.PayloadBytes, &p)
			if p.JobID == jobID {
				list = append(list, p)
				done = done || p.State == final
			}
		}
		if done {
			return list
		}
		time.Sleep(50 * time.Millisecond)
	}
	r.t.Fatalf("no %s RESULT for %s", final, jobID)
	return nil
}

func TestScriptJob(t *testing.T) {
	r := newRig(t)
	body := `read -r input; echo "hello $MMP_P_WHO"; echo "warn" >&2; printf '{"summary":"ok","reboot_required":true,"n":%d}' 3 > "$MMP_RESULT"`
	tk := script("lab.hello", body, "json", 30)
	ml := int64(16)
	tk.Params = map[string]payload.ParamSpec{"who": {Type: "string", MaxLen: &ml, Default: "world"}}
	d := r.catalog(1, tk)[0]
	env, j := r.job(d, nil)
	if resp := r.submit(env); !resp.Accepted || resp.State != "queued" {
		t.Fatalf("submit: %+v", resp)
	}
	res := r.results(j.JobID, "finished")
	if len(res) != 2 || res[0].State != "queued" || res[0].StartedBoot != nil {
		t.Fatalf("results: %+v", res)
	}
	f := res[1]
	if f.Stdout != "hello world\n" || f.Stderr != "warn\n" || *f.ExitCode != 0 || f.RebootRequired == nil || !*f.RebootRequired || f.StartedBoot == nil {
		t.Fatalf("final: %+v", f)
	}
	if f.RunID != res[0].RunID || f.JobDigest != res[0].JobDigest {
		t.Fatal("run_id or job_digest differs between queued and finished")
	}
	// T35/T51: a re-delivery returns the recorded state without a new RESULT; a different job reusing the ID is a replay.
	if resp := r.submit(env); resp.State != "finished" || !resp.Accepted {
		t.Fatalf("re-delivery: %+v", resp)
	}
	other, _ := r.job(d, func(x *payload.Job) { x.JobID = j.JobID; x.NotAfter += 1 })
	if resp := r.submit(other); resp.Refusal != string(refusal.Replay) {
		t.Fatalf("job_id reuse: %+v", resp)
	}
	if n := len(r.results(j.JobID, "finished")); n != 2 {
		t.Fatalf("re-delivery added RESULTs: %d", n)
	}
	// STATUS: signed, schema-valid, reports the held versions.
	out, err := r.x.Handle(r.ctx, ipc.OpStatus, json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	o, _, _ := envelope.Open(out.(json.RawMessage), inst)
	if code, path, err := semantic.Validate("STATUS", o.PayloadBytes); code != refusal.OK {
		t.Fatal(code, path, err)
	}
	var s payload.Status
	canon.Decode(o.PayloadBytes, &s)
	if s.Held.Policy != 1 || s.Held.Catalog != 1 || s.Held.Record != 1 || s.DeviceID != r.device || s.Seq != 1 {
		t.Fatalf("status: %+v", s)
	}
}

func TestFailures(t *testing.T) {
	r := newRig(t)
	ds := r.catalog(1,
		script("lab.bad-json", `echo '{"a":' > "$MMP_RESULT"`, "json", 30),
		script("lab.not-object", `echo '[1,2]' > "$MMP_RESULT"`, "json", 30),
		script("lab.too-large", `head -c 300000 /dev/zero | tr '\0' 'a' | sed 's/^/"/; s/$/"/' > "$MMP_RESULT"`, "json", 30),
		script("lab.timeout", `sleep 30`, "text", 1),
		script("lab.exit3", `echo out; exit 3`, "text", 30),
		script("lab.symlink", `ln -sf /etc/hostname "$MMP_WORKDIR/stdout"; echo done >&2`, "text", 30),
		script("lab.deep", `printf '%s' '{"a":[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]}' > "$MMP_RESULT"`, "json", 30),
	)
	want := []struct{ state, serr, term string }{
		{"failed", "invalid_json", ""}, {"failed", "not_object", ""}, {"failed", "too_large", ""},
		{"failed", "", "timeout"}, {"failed", "", ""}, {"finished", "", ""}, {"failed", "invalid_json", ""},
	}
	var jobsIDs []string
	for _, d := range ds {
		env, j := r.job(d, nil)
		if resp := r.submit(env); !resp.Accepted {
			t.Fatalf("submit: %+v", resp)
		}
		jobsIDs = append(jobsIDs, j.JobID)
	}
	for i, id := range jobsIDs {
		res := r.results(id, want[i].state)
		f := res[len(res)-1]
		if f.StructuredError != want[i].serr || f.Termination != want[i].term || f.Structured != nil {
			t.Errorf("task %d: %+v", i, f)
		}
		if i == 4 && (*f.ExitCode != 3 || f.Stdout != "out\n") {
			t.Errorf("exit 3: %+v", f)
		}
		if i == 5 && (f.OutputError == nil || f.OutputError.Stream != "stdout" || f.OutputError.Reason != "symlink" || f.Stderr != "done\n") {
			t.Errorf("symlinked stdout (T88): %+v", f)
		}
	}
}

func TestRefusals(t *testing.T) {
	r := newRig(t)
	d := r.catalog(1, script("lab.x", "true", "text", 30))[0]
	// Expired job: refused at intake with a signed RESULT.
	env, j := r.job(d, func(x *payload.Job) { x.IssuedAt -= 3000; x.NotBefore -= 7200; x.NotAfter = time.Now().Unix() - 3600 })
	if resp := r.submit(env); resp.Accepted || resp.Refusal != string(refusal.Expired) {
		t.Fatalf("expired: %+v", resp)
	}
	if res := r.results(j.JobID, "refused"); res[0].RefusalCode != string(refusal.Expired) {
		t.Fatalf("%+v", res)
	}
	// A job signed by an unknown key is refused before the journal (no RESULT can name it).
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	bad, _ := devtrust.Sign("JOB", inst, payload.Job{JobID: ids.NewUUIDv7(), DeviceID: r.device, TaskDigest: d, Params: map[string]any{},
		IssuedAt: 1, NotBefore: 1, NotAfter: 2, PolicyVersion: 1, Authorization: payload.Authorization{Mode: "none"}}, stranger)
	if resp := r.submit(bad); resp.Refusal != string(refusal.SigJob) {
		t.Fatalf("forged job: %+v", resp)
	}
	// N145: it shows up in the signed STATUS by digest and code, never as a RESULT or a journal row.
	r.submit(bad) // a repeat is one entry
	// Bytes that aren't a usable envelope are named by the SHA-256 of what the executor received; IPC hands it the
	// JCS form of the JSON value, so this one is written in JCS form already.
	garbage := []byte(`{"installation_id":"` + inst + `","payload":"!","sigs":[],"type":"JOB","ver":1}`)
	r.submit(garbage)
	s := r.status()
	bd, _ := devtrust.Digest(bad)
	gd := sha256.Sum256(garbage)
	if len(s.IntakeRejected) != 2 || s.IntakeRejected[0].Digest != bd || s.IntakeRejected[0].Code != string(refusal.SigJob) ||
		s.IntakeRejected[1].Digest != ids.FormatDigest(gd[:]) || s.IntakeRejected[1].Code != string(refusal.Envelope) {
		t.Fatalf("intake_rejected: %+v", s.IntakeRejected)
	}
	var n int
	r.x.Store.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE job_digest = ?", bd).Scan(&n)
	if n != 0 {
		t.Fatal("unauthenticated job journaled")
	}
	r.x.Now = func() int64 { return time.Now().Unix() + 86400 }
	if s := r.status(); len(s.IntakeRejected) != 0 {
		t.Fatalf("entries kept past 24 h: %+v", s.IntakeRejected)
	}
	r.x.Now = func() int64 { return time.Now().Unix() }
	// T9: an older catalog is refused; T38: a catalog with a digest the executor lacks stays pending.
	old, _ := r.keys.Catalog(1, time.Now().Unix(), []string{d})
	if resp := r.install(old); resp.Installed || resp.Refusal != string(refusal.VersionRollback) {
		t.Fatalf("old catalog: %+v", resp)
	}
	_, missing, _ := r.keys.Task(script("lab.y", "true", "text", 30))
	pending, _ := r.keys.Catalog(2, time.Now().Unix(), []string{d, missing})
	if resp := r.install(pending); !resp.Installed {
		t.Fatalf("pending catalog: %+v", resp)
	}
	v, _ := r.x.Versions()
	if v.Catalog != 1 || v.CatalogPending == nil || *v.CatalogPending != 2 {
		t.Fatalf("versions: %+v", v)
	}
	// T11: a JOB envelope presented as an object to install is refused.
	if resp := r.install(env); resp.Installed {
		t.Fatal("JOB installed as an object")
	}
	// A POLICY not signed by the pinned root is refused.
	other, _ := devtrust.New(inst, "mmp.example.test")
	p2, _ := other.Policy(devtrust.PolicyOpts{Version: 2, CreatedAt: time.Now().Unix(), ServerTLSCAs: [][]byte{selfSignedDER(t)},
		JobKeys: []payload.JobKey{{KeyID: other.RootKeyID(), Alg: "ed25519", Pub: envelope.B64.EncodeToString(other.Root().Public().(ed25519.PublicKey)), NotBefore: 0, NotAfter: 1}}})
	if resp := r.install(p2); resp.Installed || resp.Refusal != string(refusal.SigThreshold) {
		t.Fatalf("foreign policy: %+v", resp)
	}
	if !strings.HasPrefix(string(refusal.SigThreshold), "E_") {
		t.Fatal()
	}
}
