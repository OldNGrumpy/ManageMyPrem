// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package devtrust is TEST ONLY. Since slice 2a no command uses it: trust objects come from mmp-sign with
// passphrase-protected key files, and approvers sign with mmp-approve (slice 2b).
// Unit tests keep using it to build signed fixtures in memory.
//
// It holds a trust root key, one catalog signer key and one software "approver" (an Ed25519 WebAuthn credential
// emulated in memory) in a single JSON file, and builds and signs the global objects slice 1 needs with exactly the
// formats of LLD Common 4 and 5: POLICY, BASELINE, TASK, CATALOG, and a DEVICE_RECORD carrying a WebAuthn assertion
// with origin "mmp-approve:". Real installations keep the trust root and catalog signer keys offline (HLD 3.4) and
// sign device records with a hardware authenticator; nothing here is fit for that. mmp-devsign (mmp-server) is the
// command-line front end, and the client, server and end-to-end tests use the same builders.
package devtrust

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"

	"mmp/common/canon"
	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/common/testauthn"
	"mmp/common/webauthn"
)

var b64 = base64.RawURLEncoding

// ApproverOrigin is the client data origin mmp-approve uses (Common 6.3).
const ApproverOrigin = testauthn.NativeOrigin

// Keys is the development key set. Seeds are stored in the clear: development only.
type Keys struct {
	InstallationID string `json:"installation_id"`
	RPID           string `json:"rp_id"`
	RootSeed       []byte `json:"root_seed"`
	CatalogSeed    []byte `json:"catalog_seed"`
	// Approver is a software WebAuthn credential (package testauthn, tests only).
	Approver     *testauthn.Authenticator `json:"approver"`
	ApproverUser string                   `json:"approver_user_id"`
}

// New creates a fresh key set for an installation.
func New(installationID, rpID string) (*Keys, error) {
	k := &Keys{InstallationID: installationID, RPID: rpID, RootSeed: rnd(32), CatalogSeed: rnd(32),
		Approver: testauthn.MustNew(webauthn.AlgEdDSA)}
	k.ApproverUser = ids.NewUUIDv7()
	return k, nil
}

func rnd(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// Load reads a key set written by Save.
func Load(path string) (*Keys, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var k Keys
	if err := json.Unmarshal(b, &k); err != nil {
		return nil, err
	}
	if len(k.RootSeed) != 32 || len(k.CatalogSeed) != 32 || k.Approver == nil {
		return nil, errors.New("devtrust: bad key file")
	}
	return &k, nil
}

// Save writes the key set (mode 0600).
func (k *Keys) Save(path string) error {
	b, err := json.MarshalIndent(k, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

func (k *Keys) Root() ed25519.PrivateKey       { return ed25519.NewKeyFromSeed(k.RootSeed) }
func (k *Keys) CatalogKey() ed25519.PrivateKey { return ed25519.NewKeyFromSeed(k.CatalogSeed) }

// RootKeyID is the trust root key ID pinned in trust.json.
func (k *Keys) RootKeyID() string { return ids.Ed25519KeyID(k.Root().Public().(ed25519.PublicKey)) }

func pubEntry(priv ed25519.PrivateKey) (string, string) {
	pub := priv.Public().(ed25519.PublicKey)
	return ids.Ed25519KeyID(pub), b64.EncodeToString(pub)
}

// ApproverEntry is the POLICY.approvers entry of the software approver (COSE alg −8, roles as given).
func (k *Keys) ApproverEntry(roles ...string) webauthn.Approver {
	return k.Approver.Approver(k.ApproverUser, "dev approver (software)", false, roles...)
}

// TLSCA is a POLICY.server_tls_cas entry for a CA certificate (DER).
func TLSCA(der []byte) (payload.TLSCA, error) {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return payload.TLSCA{}, err
	}
	h := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return payload.TLSCA{SPKISHA256: ids.FormatDigest(h[:]), Cert: b64.EncodeToString(der)}, nil
}

// PolicyOpts are the server-side inputs of a POLICY.
type PolicyOpts struct {
	Version, CreatedAt  int64
	JobKeys             []payload.JobKey
	ServerTLSCAs        [][]byte // DER
	DeviceCAs           [][]byte // DER
	ToleranceS          int64    // default 300
	MinJobPolicyVersion int64
}

// PolicyPayload builds a simple-mode POLICY: one root, one catalog signer (all thresholds 1), the software approver
// with role device_record, approvals only through mmp-approve.
func (k *Keys) PolicyPayload(o PolicyOpts) (*payload.Policy, error) {
	rk, rp := pubEntry(k.Root())
	ck, cp := pubEntry(k.CatalogKey())
	p := &payload.Policy{PolicyVersion: o.Version, CreatedAt: o.CreatedAt, Mode: "simple",
		Roots:               payload.Roots{Threshold: 1, Keys: []payload.RootKey{{KeyID: rk, Pub: rp}}},
		CatalogSigners:      []payload.CatalogSigner{{KeyID: ck, Pub: cp, Name: "dev catalog signer"}},
		CatalogThresholds:   map[string]int64{"read-only": 1, "change": 1, "privileged": 1},
		ServerJobKeys:       o.JobKeys,
		MinJobPolicyVersion: o.MinJobPolicyVersion,
		DeviceCAs:           []string{},
		Approvers:           []webauthn.Approver{k.ApproverEntry("device_record")},
		ApprovalRules: payload.ApprovalRules{RPID: k.RPID,
			Origins:        map[string][]string{"browser": {"https://" + k.RPID}, "client": {ApproverOrigin}},
			Allowed:        map[string][]string{"job": {"client"}, "batch": {"client"}, "standing_approval": {"client"}, "device_record": {"client"}},
			AllowedAAGUIDs: []string{}, ApprovalMaxAgeS: 86400},
		Time: payload.PolicyTime{ToleranceS: o.ToleranceS},
	}
	if p.Time.ToleranceS == 0 {
		p.Time.ToleranceS = 300
	}
	for _, der := range o.ServerTLSCAs {
		ca, err := TLSCA(der)
		if err != nil {
			return nil, err
		}
		p.ServerTLSCAs = append(p.ServerTLSCAs, ca)
	}
	for _, der := range o.DeviceCAs {
		p.DeviceCAs = append(p.DeviceCAs, b64.EncodeToString(der))
	}
	return p, nil
}

// Policy builds and signs a POLICY with the trust root.
func (k *Keys) Policy(o PolicyOpts) ([]byte, error) {
	p, err := k.PolicyPayload(o)
	if err != nil {
		return nil, err
	}
	return Sign("POLICY", k.InstallationID, p, k.Root())
}

// DefaultClass is a permissive lab class baseline: no window enforcement, no approval for change, 72 h advance,
// 24 h validity.
func DefaultClass() payload.ClassBaseline {
	return payload.ClassBaseline{
		MaintenanceWindows: []payload.Window{{ID: "always", Days: []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"},
			Start: "00:00", End: "23:59", TZ: "UTC"}},
		RebootWindows:        []payload.Window{},
		MaxAdvanceS:          259200,
		MaxValidityS:         payload.MaxValidity{Default: 86400, Privileged: 86400},
		CollectorLimits:      map[string]payload.Interval{"inventory": {MinIntervalS: 300, MaxIntervalS: 86400}, "health": {MinIntervalS: 60, MaxIntervalS: 3600}, "logs": {MinIntervalS: 60, MaxIntervalS: 3600}},
		Buffer:               payload.Buffer{MaxBytes: 100 << 20, MaxAgeS: 604800},
		AllowedUpdateSources: []string{"respect"},
		StartMarginS:         map[string]int64{},
	}
}

// Baseline builds and signs a BASELINE with the trust root.
func (k *Keys) Baseline(version, createdAt int64, classes map[string]payload.ClassBaseline) ([]byte, error) {
	return Sign("BASELINE", k.InstallationID, payload.Baseline{BaselineVersion: version, CreatedAt: createdAt, Classes: classes}, k.Root())
}

// Task signs a TASK with the catalog signer and returns the envelope and its task digest.
func (k *Keys) Task(t payload.Task) ([]byte, string, error) {
	if t.Params == nil {
		t.Params = map[string]payload.ParamSpec{}
	}
	env, err := Sign("TASK", k.InstallationID, t, k.CatalogKey())
	if err != nil {
		return nil, "", err
	}
	d, err := Digest(env)
	return env, d, err
}

// Catalog signs a CATALOG header with the catalog signer.
func (k *Keys) Catalog(generation, createdAt int64, active []string) ([]byte, error) {
	if active == nil {
		active = []string{}
	}
	return Sign("CATALOG", k.InstallationID, payload.Catalog{Generation: generation, CreatedAt: createdAt, Active: active}, k.CatalogKey())
}

// DeviceRecord signs a DEVICE_RECORD with the software approver through origin "mmp-approve:" (Common 6.1–6.3).
// The counter is raised; Save the keys after.
func (k *Keys) DeviceRecord(r payload.DeviceRecord) ([]byte, error) {
	env, err := envelope.New("DEVICE_RECORD", 1, k.InstallationID, r)
	if err != nil {
		return nil, err
	}
	if err := k.Approver.SignEnvelope(env, k.RPID, ApproverOrigin); err != nil {
		return nil, err
	}
	return env.JSON()
}

// Sign builds an envelope of typ over the canonical payload and signs it with each Ed25519 key.
func Sign(typ, installation string, p any, keys ...ed25519.PrivateKey) ([]byte, error) {
	env, err := envelope.New(typ, 1, installation, p)
	if err != nil {
		return nil, err
	}
	for _, key := range keys {
		if err := env.SignEd25519(key); err != nil {
			return nil, err
		}
	}
	return env.JSON()
}

// Digest returns an envelope's object digest (Common 4.2).
func Digest(env []byte) (string, error) {
	var e envelope.Envelope
	if err := canon.Decode(env, &e); err != nil {
		return "", err
	}
	p, err := envelope.B64.DecodeString(e.Payload)
	if err != nil {
		return "", err
	}
	d := sha256.Sum256(envelope.ObjectBytes(e.Type, e.Ver, e.InstallationID, p))
	return ids.FormatDigest(d[:]), nil
}
