// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package publish_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mmp/common/devtrust"
	"mmp/common/envelope"
	"mmp/common/payload"
	"mmp/common/refusal"
	"mmp/server/internal/fixture"
	"mmp/server/internal/jobs"
	"mmp/server/internal/publish"
)

func code(err error) refusal.Code {
	var r *publish.RefusedError
	if errors.As(err, &r) {
		return r.Code
	}
	return "other: " + refusal.Code(err.Error())
}

// The import verifies what an executor would (LLD Server 6.1): versions, signers and thresholds, semantic checks,
// a catalog only over imported items, a device record only for the enrolled executor key.
func TestImportChecks(t *testing.T) {
	f := fixture.New(t)
	ctx := context.Background()
	now := time.Now().Unix()
	imp := func(env []byte) refusal.Code {
		_, err := f.Importer.Import(ctx, env, "test")
		if err == nil {
			return refusal.OK
		}
		return code(err)
	}
	stranger, _ := devtrust.New(f.Installation, "mmp.example.test")
	cases := []struct {
		name string
		env  func() []byte
		want refusal.Code
	}{
		{"baseline without classes (schema)", func() []byte { e, _ := f.Keys.Baseline(2, now, nil); return e }, refusal.Schema},
		{"baseline not newer", func() []byte {
			e, _ := f.Keys.Baseline(1, now, map[string]payload.ClassBaseline{"lab": devtrust.DefaultClass()})
			return e
		}, refusal.VersionRollback},
		{"baseline by a stranger's root", func() []byte {
			e, _ := stranger.Baseline(2, now, map[string]payload.ClassBaseline{"lab": devtrust.DefaultClass()})
			return e
		}, refusal.SigThreshold},
		{"task by a stranger", func() []byte { e, _, _ := stranger.Task(fixture.Script("lab.x", "true", "text")); return e }, refusal.CatalogSig},
		{"read-only root script (semantic)", func() []byte {
			tk := fixture.Script("lab.root", "true", "text")
			tk.RunAs = "system"
			e, _, _ := f.Keys.Task(tk)
			return e
		}, refusal.TaskInvalid},
		{"catalog not newer (T9)", func() []byte { e, _ := f.Keys.Catalog(1, now, []string{f.Tasks["lab.uptime"]}); return e }, refusal.VersionRollback},
		{"catalog with an unknown item", func() []byte {
			_, d, _ := f.Keys.Task(fixture.Script("lab.never", "true", "text"))
			e, _ := f.Keys.Catalog(2, now, []string{d})
			return e
		}, refusal.TaskUnknown},
		{"catalog by a stranger", func() []byte { e, _ := stranger.Catalog(2, now, []string{}); return e }, refusal.SigThreshold},
		{"other installation", func() []byte {
			o, _ := devtrust.New("01928f3e-0000-7000-8000-0000000000ff", "mmp.example.test")
			e, _ := o.Catalog(2, now, []string{})
			return e
		}, refusal.Installation},
		{"record for an unenrolled device", func() []byte {
			pub := f.ExecutorPriv.Public().(ed25519.PublicKey)
			_ = pub
			e, _ := f.Keys.DeviceRecord(payload.DeviceRecord{DeviceID: "01928f3e-0000-7000-8000-0000000000ee", RecordVersion: 1,
				Classes: []string{"lab"}, ExecutorKey: payload.ExecutorKey{KeyID: "ed25519:00000000000000000000000000000000", Alg: "ed25519",
					Pub: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}, OSFamily: "ubuntu", EnrolledAt: now})
			return e
		}, refusal.Schema},
	}
	for _, c := range cases {
		if got := imp(c.env()); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
	// A valid next catalog generation imports.
	if got := imp(func() []byte { e, _ := f.Keys.Catalog(2, now, []string{f.Tasks["lab.uptime"]}); return e }()); got != refusal.OK {
		t.Fatalf("catalog 2: %s", got)
	}
	var n int
	f.DB.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'import'").Scan(&n)
	if n != 6 { // policy, baseline, task, catalog, record, catalog 2
		t.Fatalf("imports not audited: %d", n)
	}
}

// Ordinary revocations (slice 2a): the C2 signer rule, seq = stored + 1, prev_digest linked to the stored head
// (E_REVOCATION_FORK), policy_version recorded, the revoked union filled, and job creation refuses a revoked task.
func TestImportRevocation(t *testing.T) {
	f := fixture.New(t)
	ctx := context.Background()
	stranger, _ := devtrust.New(f.Installation, "mmp.example.test")
	rev := func(seq int64, prev *string, items []payload.RevItem, keys ...ed25519.PrivateKey) []byte {
		e, err := devtrust.Sign("REVOCATION", f.Installation, payload.Revocation{RevocationSeq: seq, Items: items, Reason: "test", PrevDigest: prev}, keys...)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	imp := func(env []byte) refusal.Code {
		if _, err := f.Importer.Import(ctx, env, "test"); err != nil {
			return code(err)
		}
		return refusal.OK
	}
	byDigest := []payload.RevItem{{Kind: "task_digest", Ref: f.Tasks["lab.uptime"]}}
	if got := imp(rev(1, nil, byDigest, stranger.CatalogKey())); got != refusal.SigThreshold {
		t.Fatalf("stranger: %s", got)
	}
	bogus := "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	if got := imp(rev(3, &bogus, byDigest, f.Keys.CatalogKey())); got != refusal.RevocationGap {
		t.Fatalf("gap: %s", got)
	}
	r1 := rev(1, nil, byDigest, f.Keys.CatalogKey())
	res, err := f.Importer.Import(ctx, r1, "test")
	if err != nil {
		t.Fatal(err)
	}
	if got := imp(rev(1, nil, byDigest, f.Keys.CatalogKey())); got != refusal.VersionRollback {
		t.Fatalf("seq 1 again: %s", got)
	}
	if got := imp(rev(2, &bogus, []payload.RevItem{{Kind: "task_id", Ref: "lab.other"}}, f.Keys.Root())); got != refusal.RevocationFork {
		t.Fatalf("fork: %s", got)
	}
	if got := imp(rev(2, &res.Digest, []payload.RevItem{{Kind: "task_id", Ref: "lab.other"}}, f.Keys.Root())); got != refusal.OK {
		t.Fatalf("seq 2 by the trust root: %s", got)
	}
	var pv, n int
	f.DB.QueryRow("SELECT policy_version FROM trust_objects WHERE type = 'REVOCATION' AND version = 2").Scan(&pv)
	f.DB.QueryRow("SELECT COUNT(*) FROM revoked").Scan(&n)
	if pv != 1 || n != 2 {
		t.Fatalf("policy_version %d, revoked rows %d", pv, n)
	}
	if _, _, err := f.Creator.Create(ctx, jobsRequest(f)); err == nil {
		t.Fatal("job created for a revoked task")
	}
}

func jobsRequest(f *fixture.Fixture) jobs.Request {
	return jobs.Request{DeviceID: f.DeviceID, TaskDigest: f.Tasks["lab.uptime"], Params: map[string]any{}, CreatedBy: "test"}
}

// Slice 8: the historical import (HLD R193). Revocation 2 is lost from the database; the signer's journal export
// brings it back (policy_version null, imported_by history); one that doesn't link to 3 is refused; the end of the
// history needs the review.
func TestImportHistory(t *testing.T) {
	f := fixture.New(t)
	ctx := context.Background()
	var envs [][]byte
	prev := (*string)(nil)
	for seq := int64(1); seq <= 3; seq++ {
		e, _ := devtrust.Sign("REVOCATION", f.Installation, payload.Revocation{RevocationSeq: seq, Reason: "h", PrevDigest: prev,
			Items: []payload.RevItem{{Kind: "task_id", Ref: "lab.h" + string(rune('0'+seq))}}}, f.Keys.CatalogKey())
		res, err := f.Importer.Import(ctx, e, "test")
		if err != nil {
			t.Fatal(err)
		}
		d := res.Digest
		prev = &d
		envs = append(envs, e)
	}
	f.DB.Exec("DELETE FROM trust_objects WHERE type = 'REVOCATION' AND version = 2")
	bogus := "sha256:" + string(make64())
	other, _ := devtrust.Sign("REVOCATION", f.Installation, payload.Revocation{RevocationSeq: 2, Reason: "other", PrevDigest: &bogus,
		Items: []payload.RevItem{{Kind: "task_id", Ref: "lab.other"}}}, f.Keys.CatalogKey())
	out, err := f.Importer.ImportHistory(ctx, [][]byte{other}, false, "test")
	if err != nil || len(out) != 1 || out[0].Status != "refused" {
		t.Fatalf("unlinked 2: %v %+v", err, out)
	}
	out, err = f.Importer.ImportHistory(ctx, envs, false, "test")
	if err != nil || len(out) != 3 || out[0].Status != "present" || out[1].Status != "stored" || out[2].Status != "present" {
		t.Fatalf("history: %v %+v", err, out)
	}
	var by string
	var pv *int64
	f.DB.QueryRow("SELECT imported_by, policy_version FROM trust_objects WHERE type = 'REVOCATION' AND version = 2").Scan(&by, &pv)
	if by != "history" || pv != nil {
		t.Fatalf("stored as %s %v", by, pv)
	}
	f.DB.Exec("DELETE FROM trust_objects WHERE type = 'REVOCATION' AND version = 3")
	if out, _ := f.Importer.ImportHistory(ctx, envs[2:], false, "test"); out[0].Status != "review" {
		t.Fatalf("end of history: %+v", out)
	}
	if out, _ := f.Importer.ImportHistory(ctx, envs[2:], true, "test"); out[0].Status != "stored" {
		t.Fatalf("end of history, accepted: %+v", out)
	}
}

func make64() []byte {
	b := make([]byte, 64)
	for i := range b {
		b[i] = '0'
	}
	return b
}

// N246: the recovery_agreement vectors through the server's import. A recovery part whose head is its recovery head
// (RecoveryHeadPayload) passes verification and is then refused as not imported yet (E_ENVELOPE); any other head is
// E_SCHEMA, as on the executor and in VerifySource.
func TestRecoveryAgreementImport(t *testing.T) {
	f := fixture.New(t)
	for _, c := range loadVectors(t, "recovery_agreement") {
		var in struct {
			Payload string `json:"payload"`
		}
		var ex struct {
			Result string `json:"result"`
		}
		json.Unmarshal(c.Input, &in)
		json.Unmarshal(c.Expect, &ex)
		env, err := devtrust.Sign("REVOCATION", f.Installation, json.RawMessage(in.Payload), f.Keys.Root())
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.Importer.Import(context.Background(), env, "test")
		got := code(err)
		if got == refusal.Envelope && strings.Contains(err.Error(), "verified but not imported") {
			got = "accepted"
		}
		if string(got) != ex.Result {
			t.Errorf("%s: import %s (%v), want %s", c.Name, got, err, ex.Result)
		}
	}
}

type vecCase struct {
	Name   string          `json:"name"`
	Input  json.RawMessage `json:"input"`
	Expect json.RawMessage `json:"expect"`
}

// loadVectors reads ContractVectors/testvectors/<set>.json from a parent directory.
func loadVectors(t *testing.T, set string) []vecCase {
	wd, _ := os.Getwd()
	for d := wd; d != filepath.Dir(d); d = filepath.Dir(d) {
		b, err := os.ReadFile(filepath.Join(d, "ContractVectors", "testvectors", set+".json"))
		if err != nil {
			continue
		}
		var v struct{ Cases []vecCase }
		if err := json.Unmarshal(b, &v); err != nil || len(v.Cases) == 0 {
			t.Fatalf("%s: %v", set, err)
		}
		return v.Cases
	}
	t.Fatalf("ContractVectors/testvectors/%s.json not found", set)
	return nil
}

// N362: a ver-2 envelope (digest-form signature) is refused while an active device runs a client older than 0.14.0,
// with the devices named, and imported once they are updated; FleetCheck off imports it anyway.
func TestFleetCheckVer2(t *testing.T) {
	f := fixture.New(t)
	ctx := context.Background()
	tk := fixture.Script("lab.v2", "true", "json")
	tk.Params = map[string]payload.ParamSpec{}
	env, err := envelope.New("TASK", 2, f.Installation, tk)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.SignEd25519(f.Keys.CatalogKey()); err != nil {
		t.Fatal(err)
	}
	raw, _ := env.JSON()
	f.DB.Exec("UPDATE devices SET client_version = '0.13.5' WHERE device_id = ?", f.DeviceID)
	im := &publish.Importer{DB: f.DB, InstallationID: f.Installation, TrustRoots: []string{f.Keys.RootKeyID()}, FleetCheck: true}
	if _, err := im.Import(ctx, raw, "test"); err == nil || !strings.Contains(err.Error(), "0.13.5") {
		t.Fatalf("ver 2 with an old client: %v", err)
	}
	f.DB.Exec("UPDATE devices SET client_version = '0.14.0' WHERE device_id = ?", f.DeviceID)
	if _, err := im.Import(ctx, raw, "test"); err != nil {
		t.Fatalf("ver 2 after the update: %v", err)
	}
}
