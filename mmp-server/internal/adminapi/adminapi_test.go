// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package adminapi_test

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"mmp/common/approval"
	"mmp/common/devtrust"
	"mmp/common/envelope"
	"mmp/common/payload"
	"mmp/common/proto"
	"mmp/common/refusal"
	"mmp/common/testauthn"
	"mmp/common/webauthn"
	"mmp/server/internal/adminapi"
	"mmp/server/internal/agentapi"
	"mmp/server/internal/approveclient"
	"mmp/server/internal/authn"
	"mmp/server/internal/config"
	"mmp/server/internal/export"
	"mmp/server/internal/fixture"
	"mmp/server/internal/jobs"
	"mmp/server/internal/rbac"
)

// testBackend adapts a testauthn authenticator to approveclient.Backend, as the soft backend does in mmptest builds.
type testBackend struct{ a *testauthn.Authenticator }

func (b *testBackend) Name() string { return "test" }
func (b *testBackend) Assert(rpID string, cdj []byte, allow [][]byte) (*approveclient.Assertion, error) {
	ad, sig, err := b.a.AssertClientData(rpID, cdj)
	return &approveclient.Assertion{CredentialID: b.a.CredentialID, AuthenticatorData: ad, Signature: sig}, err
}
func (b *testBackend) Create(rpID, rpName string, u approveclient.User, cdj []byte, algs []int, excl [][]byte) (*approveclient.Attestation, error) {
	r, err := b.a.CreateClientData(rpID, cdj, ca)
	if err != nil {
		return nil, err
	}
	return &approveclient.Attestation{CredentialID: r.CredentialID, AttestationObject: r.AttestationObject}, nil
}

var ca *testauthn.TestCA

type world struct {
	t   *testing.T
	f   *fixture.Fixture
	srv *httptest.Server
	api *adminapi.Server
	ctx context.Context
}

func newWorld(t *testing.T, change payload.Task) *world {
	f := fixture.New(t, change)
	cfg := &config.Config{InstallationID: f.Installation, TrustRootKeyIDs: []string{f.Keys.RootKeyID()}}
	cfg.Admin.RPID, cfg.Admin.ServerName, cfg.Admin.Origins = "mmp.example.test", "mmp.example.test", []string{"https://mmp.example.test:9443"}
	api, err := adminapi.New(cfg, f.DB, log.New(os.Stderr, "adminapi test: ", 0))
	if err != nil {
		t.Fatal(err)
	}
	rbac.EnsureDefaults(context.Background(), f.DB)
	srv := httptest.NewTLSServer(api.Handler())
	t.Cleanup(srv.Close)
	return &world{t: t, f: f, srv: srv, api: api, ctx: context.Background()}
}

func (w *world) client() *approveclient.Client {
	return &approveclient.Client{BaseURL: w.srv.URL, ServerName: "mmp.example.test", HTTP: w.srv.Client()}
}

type approverT struct {
	name, id string
	a        *testauthn.Authenticator
	c        *approveclient.Client
	keyID    string
}

// user creates a user with roles, registers a credential with a one-time code, and signs in.
func (w *world) user(name, purpose string, roles ...string) *approverT {
	u, err := w.api.Auth.CreateUser(w.ctx, name, false)
	if err != nil {
		w.t.Fatal(err)
	}
	for _, r := range roles {
		rbac.Bind(w.ctx, w.f.DB, u.ID, r)
	}
	code, err := w.api.Auth.RegistrationCode(w.ctx, u.ID, purpose, "test")
	if err != nil {
		w.t.Fatal(err)
	}
	ap := &approverT{name: name, id: u.ID, a: testauthn.MustNew(webauthn.AlgES256), c: w.client()}
	r, err := ap.c.Register(u.ID, purpose, code, &testBackend{ap.a})
	if err != nil {
		w.t.Fatalf("register %s: %v", name, err)
	}
	ap.keyID = r.KeyID
	if purpose != "approver" {
		if _, err := ap.c.Login(name, &testBackend{ap.a}); err != nil {
			w.t.Fatalf("login %s: %v", name, err)
		}
	}
	return ap
}

// policy imports the next POLICY with the given registered credentials as approvers.
func (w *world) policy(hardened bool, aps ...*approverT) {
	x := &export.Exporter{DB: w.f.DB, InstallationID: w.f.Installation, Now: time.Now}
	d, err := x.Policy(w.ctx, nil, "", func(p *payload.Policy) error {
		cs, err := authn.Credentials(w.ctx, w.f.DB, "")
		if err != nil {
			return err
		}
		for _, ap := range aps {
			for _, c := range cs {
				if c.KeyID == ap.keyID {
					p.Approvers = slices.DeleteFunc(p.Approvers, func(x webauthn.Approver) bool { return x.KeyID == c.KeyID })
					p.Approvers = append(p.Approvers, webauthn.Approver{KeyID: c.KeyID, UserID: c.UserID, DisplayName: ap.name,
						CredentialID: c.CredentialID, Alg: c.Alg, PublicKeySPKI: c.PublicKeySPKI, DeviceBound: c.DeviceBound,
						AAGUID: c.AAGUID, Roles: []string{"approve", "request", "device_record"}})
				}
			}
		}
		if hardened {
			p.Mode = "hardened"
			p.ApprovalRules.RequireDistinctApprover = true
			for k := range p.ApprovalRules.Allowed {
				p.ApprovalRules.Allowed[k] = []string{"client"}
			}
		}
		return nil
	})
	if err != nil {
		w.t.Fatal(err)
	}
	pb, _ := d.PayloadBytes()
	var pp payload.Policy
	json.Unmarshal(pb, &pp)
	env, err := devtrust.Sign("POLICY", w.f.Installation, &pp, w.f.Keys.Root())
	if err != nil {
		w.t.Fatal(err)
	}
	w.f.Import(w.t, env)
}

func (w *world) approve(ap *approverT, id, role string) (*approveclient.SubmitResult, error) {
	b, err := ap.c.Bundle(id)
	if err != nil {
		return nil, err
	}
	v, err := approval.Verify(b, w.f.Installation, []string{w.f.Keys.RootKeyID()}, time.Now().Unix())
	if err != nil {
		w.t.Fatalf("verify bundle: %v", err)
	}
	env, digest, err := v.Build(role, ap.id, time.Now().Unix())
	if err != nil {
		return nil, err
	}
	if err := approveclient.Sign(env, digest, v.Policy.ApprovalRules.RPID, v.Credentials(ap.id), &testBackend{ap.a}); err != nil {
		w.t.Fatal(err)
	}
	return ap.c.Submit(env)
}

func code(err error) string {
	var e *approveclient.APIError
	if errors.As(err, &e) {
		return e.Code
	}
	if err != nil {
		return err.Error()
	}
	return "OK"
}

func TestApprovalFlow(t *testing.T) {
	var err error
	if ca, err = testauthn.NewTestCA(); err != nil {
		t.Fatal(err)
	}
	change := fixture.Script("lab.change", "true\n", "text")
	change.Risk = "change"
	w := newWorld(t, change)
	alice := w.user("alice", "both", "approver", "operator")
	bob := w.user("bob", "both", "approver")
	nobody := w.user("carol", "login") // signs in, holds no approve permission

	// A pending credential signs in but isn't an approver (R217); registration verified packed attestation.
	cs, _ := authn.Credentials(w.ctx, w.f.DB, alice.id)
	if len(cs) != 1 || cs[0].AttestationFmt != "packed" || cs[0].AttestationType != "basic" || !cs[0].DeviceBound || cs[0].InPolicyVersion != 0 {
		t.Fatalf("alice's credential: %+v", cs)
	}
	if _, err := nobody.c.Requests(); code(err) != "E_FORBIDDEN" {
		t.Fatalf("no approve permission: %v", err)
	}

	// A change job on a class that requires approval waits; the device gets nothing yet.
	cls := devtrust.DefaultClass()
	cls.ApprovalRequiredForChange = true
	be, _ := w.f.Keys.Baseline(2, time.Now().Unix(), map[string]payload.ClassBaseline{"lab": cls})
	w.f.Import(t, be)
	id, digest, state, err := w.f.Creator.CreateWithState(w.ctx, jobs.Request{DeviceID: w.f.DeviceID, TaskDigest: w.f.Tasks["lab.change"], CreatedBy: "test"})
	if err != nil || state != "awaiting_approval" {
		t.Fatalf("job: %v %s", err, state)
	}
	ag := agentapi.New(&config.Config{InstallationID: w.f.Installation}, w.f.DB, log.New(os.Stderr, "", 0), nil)
	if wr, _, _ := ag.Compute(w.ctx, w.f.DeviceID, proto.WorkQuery{}); len(wr.Jobs) != 0 {
		t.Fatal("a job awaiting approval was delivered")
	}

	// Before the POLICY lists alice, her approval is refused (she isn't an approver yet: 8.4 step 4).
	if _, err := w.approve(alice, id, "approve"); err == nil || !strings.Contains(err.Error(), "role") && code(err) != string(refusal.ApprovalInvalid) {
		t.Fatalf("approval before the POLICY lists the key: %v", err)
	}
	w.policy(false, alice, bob)
	cs, _ = authn.Credentials(w.ctx, w.f.DB, alice.id)
	if cs[0].InPolicyVersion != 2 {
		t.Fatalf("credential not active after the POLICY import: %+v", cs[0])
	}

	// A sign-in assertion replayed as an approval (T133, R215) is refused.
	b, _ := alice.c.Bundle(id)
	v, err := approval.Verify(b, w.f.Installation, []string{w.f.Keys.RootKeyID()}, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	env, _, _ := v.Build("approve", alice.id, time.Now().Unix())
	nonce := make([]byte, 32)
	ch, _ := webauthn.LoginChallenge(nonce, "mmp.example.test")
	login, _ := alice.a.Assert("mmp.example.test", testauthn.NativeOrigin, ch[:])
	env.Sigs = []envelope.Sig{login}
	if _, err := alice.c.Submit(env); code(err) != string(refusal.ApprovalInvalid) {
		t.Fatalf("sign-in assertion as approval: %v", err)
	}

	// Simple mode: alice approves; the job is ready and travels with its approval.
	res, err := w.approve(alice, id, "approve")
	if err != nil || !res.Complete || res.JobsReady != 1 {
		t.Fatalf("approve: %v %+v", err, res)
	}
	wr, _, err := ag.Compute(w.ctx, w.f.DeviceID, proto.WorkQuery{})
	if err != nil || len(wr.Jobs) != 1 || len(wr.Jobs[0].Approvals) != 1 {
		t.Fatalf("delivery: %v %+v", err, wr)
	}
	_ = digest

	// Hardened: requester and a different approver; the same user twice is E_SAME_APPROVER.
	w.policy(true, alice, bob)
	id2, _, _, err := w.f.Creator.CreateWithState(w.ctx, jobs.Request{DeviceID: w.f.DeviceID, TaskDigest: w.f.Tasks["lab.change"], CreatedBy: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if res, err := w.approve(alice, id2, "request"); err != nil || res.Complete {
		t.Fatalf("request: %v %+v", err, res)
	}
	if _, err := w.approve(alice, id2, "approve"); code(err) != string(refusal.SameApprover) {
		t.Fatalf("same approver twice: %v", err)
	}
	if res, err := w.approve(bob, id2, "approve"); err != nil || !res.Complete {
		t.Fatalf("distinct approver: %v %+v", err, res)
	}

	// A batch (7.3, Common 6.5): the approvers sign the Merkle root mmp-approve recomputed; each job travels with its
	// proof and the batch's approvals.
	bt, err := w.f.Creator.CreateBatch(w.ctx, jobs.BatchRequest{Request: jobs.Request{TaskDigest: w.f.Tasks["lab.change"], CreatedBy: "test"},
		DeviceIDs: []string{w.f.DeviceID}})
	if err != nil {
		t.Fatal(err)
	}
	if res, err := w.approve(alice, bt.ID, "request"); err != nil || res.Complete {
		t.Fatalf("batch request: %v %+v", err, res)
	}
	if res, err := w.approve(bob, bt.ID, "approve"); err != nil || !res.Complete || res.JobsReady != 1 {
		t.Fatalf("batch approve: %v %+v", err, res)
	}
	wr, _, err = ag.Compute(w.ctx, w.f.DeviceID, proto.WorkQuery{})
	found := false
	for _, j := range wr.Jobs {
		if j.BatchProof != nil && j.BatchProof.Root == bt.Root && len(j.Approvals) == 2 {
			found = true
		}
	}
	if err != nil || !found {
		t.Fatalf("batch job delivery: %v %+v", err, wr.Jobs)
	}

	// Step-up: registering a further credential needs a fresh sign-in; a session older than 5 minutes doesn't do.
	w.api.Auth.Now = func() time.Time { return time.Now().Add(6 * time.Minute) }
	if _, err := bob.c.Register("me", "both", "", &testBackend{testauthn.MustNew(webauthn.AlgEdDSA)}); code(err) != "E_STEP_UP_REQUIRED" {
		t.Fatalf("registration without step-up: %v", err)
	}
	w.api.Auth.Now = nil

	// An approver-only credential can't sign in (R217).
	dave := w.user("dave", "approver", "approver")
	if _, err := dave.c.Login("dave", &testBackend{dave.a}); err == nil {
		t.Fatal("approver-only credential signed in")
	}
	// Failed sign-ins are rate limited per source (12.3).
	for i := 0; i < 6; i++ {
		_, err = dave.c.Login("alice", &testBackend{dave.a})
	}
	if code(err) != "E_RATE_LIMITED" {
		t.Fatalf("after failed sign-ins: %v", err)
	}
}

// 8.4 step 3: device_bound only for certificate attestation with BE = 0; anchored only to the configured roots;
// a registration challenge is single use.
func TestAttestationKinds(t *testing.T) {
	w := newWorld(t, fixture.Script("lab.x", "true\n", "text"))
	var err error
	if ca, err = testauthn.NewTestCA(); err != nil {
		t.Fatal(err)
	}
	reg := func(name string, a *testauthn.Authenticator) authn.Credential {
		u, _ := w.api.Auth.CreateUser(w.ctx, name, false)
		rbac.Bind(w.ctx, w.f.DB, u.ID, "approver")
		code, _ := w.api.Auth.RegistrationCode(w.ctx, u.ID, "both", "test")
		if _, err := w.client().Register(u.ID, "both", code, &testBackend{a}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := w.client().Register(u.ID, "both", code, &testBackend{testauthn.MustNew(webauthn.AlgEdDSA)}); code2(err) != "E_UNAUTHORIZED" {
			t.Fatalf("%s: a registration code worked twice: %v", name, err)
		}
		cs, _ := authn.Credentials(w.ctx, w.f.DB, u.ID)
		return cs[0]
	}
	if c := reg("packed", testauthn.MustNew(webauthn.AlgES256)); c.AttestationType != "basic" || !c.DeviceBound {
		t.Fatalf("packed: %+v", c)
	}
	synced := testauthn.MustNew(webauthn.AlgEdDSA)
	synced.BackupEligible = true
	if c := reg("synced", synced); c.DeviceBound || !c.BackupEligible {
		t.Fatalf("synced passkey: %+v", c)
	}
	ca = nil
	if c := reg("none", testauthn.MustNew(webauthn.AlgRS256)); c.AttestationType != "none" || c.DeviceBound || c.Alg != webauthn.AlgRS256 {
		t.Fatalf("none: %+v", c)
	}
	// With attestation roots configured, an unanchored chain isn't device-bound; one from the roots is.
	ca, _ = testauthn.NewTestCA()
	other, _ := testauthn.NewTestCA()
	w.api.Auth.AttestationRoots = x509.NewCertPool()
	w.api.Auth.AttestationRoots.AddCert(other.Cert)
	if c := reg("unanchored", testauthn.MustNew(webauthn.AlgES256)); c.AttestationType != "basic" || c.DeviceBound {
		t.Fatalf("unanchored: %+v", c)
	}
	w.api.Auth.AttestationRoots.AddCert(ca.Cert)
	if c := reg("anchored", testauthn.MustNew(webauthn.AlgES256)); c.AttestationType != "anchored" || !c.DeviceBound {
		t.Fatalf("anchored: %+v", c)
	}
}

func code2(err error) string { return code(err) }

// N163 (decided 21 Nov): with require_device_bound on, an approver key needs attestation roots, and counts
// only when its attestation chains to one. A sign-in-only key and policies without the setting are unaffected.
func TestDeviceBoundNeedsRoots(t *testing.T) {
	w := newWorld(t, fixture.Script("lab.x", "true\n", "text"))
	ca, _ = testauthn.NewTestCA()
	reg := func(name, purpose string) (authn.Credential, error) {
		u, _ := w.api.Auth.CreateUser(w.ctx, name, false)
		rbac.Bind(w.ctx, w.f.DB, u.ID, "approver")
		code, _ := w.api.Auth.RegistrationCode(w.ctx, u.ID, purpose, "test")
		if _, err := w.client().Register(u.ID, purpose, code, &testBackend{testauthn.MustNew(webauthn.AlgES256)}); err != nil {
			return authn.Credential{}, err
		}
		cs, _ := authn.Credentials(w.ctx, w.f.DB, u.ID)
		return cs[0], nil
	}
	if c, err := reg("before", "both"); err != nil || !c.DeviceBound {
		t.Fatalf("require_device_bound off: unchanged: %v %+v", err, c)
	}
	x := &export.Exporter{DB: w.f.DB, InstallationID: w.f.Installation, Now: time.Now}
	d, err := x.Policy(w.ctx, nil, "", func(p *payload.Policy) error { p.ApprovalRules.RequireDeviceBound = true; return nil })
	if err != nil {
		t.Fatal(err)
	}
	pb, _ := d.PayloadBytes()
	var pp payload.Policy
	json.Unmarshal(pb, &pp)
	env, _ := devtrust.Sign("POLICY", w.f.Installation, &pp, w.f.Keys.Root())
	w.f.Import(t, env)

	if _, err := reg("noroots", "both"); code(err) != "E_ATTESTATION_ROOTS_REQUIRED" {
		t.Fatalf("approver key without roots: %v", err)
	}
	if _, err := reg("loginonly", "login"); err != nil {
		t.Fatalf("a sign-in key needs no roots: %v", err)
	}
	other, _ := testauthn.NewTestCA()
	w.api.Auth.AttestationRoots = x509.NewCertPool()
	w.api.Auth.AttestationRoots.AddCert(other.Cert)
	if c, err := reg("unanchored", "both"); err != nil || c.DeviceBound {
		t.Fatalf("unanchored with roots: %v %+v", err, c)
	}
	w.api.Auth.AttestationRoots.AddCert(ca.Cert)
	if c, err := reg("anchored", "both"); err != nil || !c.DeviceBound || c.AttestationType != "anchored" {
		t.Fatalf("anchored: %v %+v", err, c)
	}
}
