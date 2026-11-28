// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package payload

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"reflect"
	"strings"
	"testing"

	"mmp/common/canon"
	"mmp/common/ids"
	"mmp/common/semantic"
	"mmp/common/webauthn"
)

var b64 = base64.RawURLEncoding

func edKey(seed byte) (string, string) {
	pub := ed25519.NewKeyFromSeed(make32(seed)).Public().(ed25519.PublicKey)
	return ids.Ed25519KeyID(pub), b64.EncodeToString(pub)
}

func make32(b byte) []byte {
	s := make([]byte, 32)
	for i := range s {
		s[i] = b
	}
	return s
}

func digest(s string) string { h := sha256.Sum256([]byte(s)); return ids.FormatDigest(h[:]) }

var prevDigest = digest("rev1")

const uuid = "01928f3e-0000-7000-8000-000000000001"

func samples() map[string]any {
	rk, rp := edKey(1)
	ck, cp := edKey(2)
	jk, jp := edKey(3)
	xk, xp := edKey(4)
	cred := []byte("credential")
	tru := true
	pat := "[a-z]+"
	ml := int64(16)
	exit := int64(0)
	return map[string]any{
		"POLICY": Policy{PolicyVersion: 1, CreatedAt: 1000, Mode: "simple",
			Roots:             Roots{Threshold: 1, Keys: []RootKey{{rk, rp}}},
			CatalogSigners:    []CatalogSigner{{ck, cp, "dev"}},
			CatalogThresholds: map[string]int64{"read-only": 1, "change": 1, "privileged": 1},
			ServerJobKeys:     []JobKey{{jk, "ed25519", jp, 0, 2000000000}},
			ServerTLSCAs:      []TLSCA{{digest("ca"), b64.EncodeToString([]byte("der"))}},
			DeviceCAs:         []string{b64.EncodeToString([]byte("der"))},
			Approvers: []webauthn.Approver{{KeyID: ids.WebAuthnKeyID(cred), UserID: uuid, DisplayName: "dev",
				CredentialID: b64.EncodeToString(cred), Alg: -8, PublicKeySPKI: b64.EncodeToString([]byte("spki")),
				DeviceBound: true, Roles: []string{"device_record"}}},
			ApprovalRules: ApprovalRules{RPID: "mmp.example.test", Origins: map[string][]string{"browser": {"https://mmp.example.test:9443"}, "client": {"mmp-approve:"}},
				Allowed:        map[string][]string{"job": {"client"}, "batch": {"client"}, "standing_approval": {"client"}, "device_record": {"client"}},
				AllowedAAGUIDs: []string{}, ApprovalMaxAgeS: 86400},
			Time: PolicyTime{ToleranceS: 300}},
		"BASELINE": Baseline{BaselineVersion: 1, CreatedAt: 1000, Classes: map[string]ClassBaseline{"lab": {
			MaintenanceWindows: []Window{{"w1", []string{"mon"}, "01:00", "03:00", "Europe/Stockholm"}}, RebootWindows: []Window{},
			EnforceWindows: true, MaxAdvanceS: 259200, MaxValidityS: MaxValidity{86400, 86400},
			CollectorLimits: map[string]Interval{"health": {60, 3600}}, Buffer: Buffer{100 << 20, 604800},
			AllowedUpdateSources: []string{"respect"}, StartMarginS: map[string]int64{}}}},
		"DEVICE_RECORD": DeviceRecord{DeviceID: uuid, RecordVersion: 1, Classes: []string{"lab"},
			ExecutorKey: ExecutorKey{xk, "ed25519", xp}, OSFamily: "ubuntu", EnrolledAt: 1000},
		"TASK": Task{TaskID: "lab.uptime", Version: "1.0.0", Name: "Uptime", OS: []TaskOS{{"ubuntu", "22.04"}},
			Kind: "script", Interpreter: "bash", Body: "uptime\n", RunAs: "unprivileged",
			Params: map[string]ParamSpec{"who": {Type: "string", Pattern: &pat, MaxLen: &ml, Required: &tru, Default: "abc"}},
			Risk:   "read-only", Reboot: "never", Network: "none", TimeoutS: 60, Output: TaskOutput{"json"}},
		"CATALOG": Catalog{Generation: 1, CreatedAt: 1000, Active: []string{digest("t")}},
		"APPROVAL": Approval{ApprovalID: uuid, Role: "approve", Subject: ApprovalSubject{BatchRoot: digest("r"), Count: 3},
			UserID: uuid, CreatedAt: 1000, ExpiresAt: 2000, OutsideWindow: &tru},
		"REVOCATION": Revocation{RevocationSeq: 2, Items: []RevItem{{"task_digest", digest("t")}, {"task_id", "lab.uptime"}},
			Reason: "superseded", PrevDigest: &prevDigest},
		"JOB": Job{JobID: uuid, DeviceID: uuid, TaskDigest: digest("t"), Params: map[string]any{"who": "x"},
			IssuedAt: 1000, NotBefore: 1000, NotAfter: 2000, PolicyVersion: 1, Authorization: Authorization{Mode: "none"}},
		"RESULT": Result{JobID: uuid, RunID: uuid, DeviceID: uuid, TaskDigest: digest("t"), JobDigest: digest("j"),
			Boot: Boot{"b", 1}, StartedBoot: &Boot{"b", 1}, State: "finished", ExitCode: &exit, Stdout: "up", Stderr: "",
			Structured: map[string]any{"summary": "ok"}, RebootRequired: new(bool)},
		"STATUS": Status{DeviceID: uuid, Seq: 1, ClientVersion: "0.1.0", ExecutorKey: StatusKey{xk, "ed25519"},
			QueuedJobs: QueuedJobs{IDs: []string{}}, TimeSync: TimeSync{"chrony", true}, Boot: Boot{"b", 1},
			Warnings: []string{}, KeyStorage: "software",
			IntakeRejected: []IntakeRejection{{Digest: digest("x"), Code: "E_SIG_JOB", At: 999}}},
	}
}

// Every struct, filled as the schema says, marshals to a payload that passes the schema and the semantic checks,
// and decodes back with the exact member check.
func TestStructsMatchSchema(t *testing.T) {
	for typ, v := range samples() {
		b, err := canon.Marshal(v)
		if err != nil {
			t.Fatal(typ, err)
		}
		if code, path, err := semantic.Validate(typ, b); err != nil {
			t.Errorf("%s: %s at %s: %v\n%s", typ, code, path, err, b)
			continue
		}
		out := reflect.New(reflect.TypeOf(v))
		if err := canon.Decode(b, out.Interface()); err != nil {
			t.Errorf("%s: decode: %v", typ, err)
		}
		again, _ := canon.Marshal(out.Elem().Interface())
		if string(again) != string(b) {
			t.Errorf("%s: round trip differs\n%s\n%s", typ, b, again)
		}
	}
}

// Optional members a slice-1 struct leaves untyped still decode (nothing schema-valid is refused by the struct).
func TestUntypedMembersDecode(t *testing.T) {
	in := `{"action":"health.collect","kind":"builtin","name":"h","network":"none","os":[{"family":"ubuntu","min_version":"1"}],` +
		`"output":{"format":"json"},"params":{},"reboot":"never","risk":"read-only","task_id":"health","timeout_s":60,"version":"1.0.0","idempotent":true,"expires_at":5}`
	var tk Task
	if err := canon.Decode([]byte(in), &tk); err != nil || tk.Action != "health.collect" || *tk.ExpiresAt != 5 {
		t.Fatal(err, tk)
	}
}

// The first ordinary revocation carries prev_digest null.
func TestRevocationFirstPrevNull(t *testing.T) {
	b, _ := canon.Marshal(Revocation{RevocationSeq: 1, Items: []RevItem{}, Reason: "r"})
	if code, path, err := semantic.Validate("REVOCATION", b); err != nil {
		t.Fatal(code, path, err, string(b))
	}
	if !strings.Contains(string(b), `"prev_digest":null`) {
		t.Fatal(string(b))
	}
}
