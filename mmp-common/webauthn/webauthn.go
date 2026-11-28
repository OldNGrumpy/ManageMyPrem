// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package webauthn verifies WebAuthn assertions the way MMP uses them (LLD Common 6): the challenge is the raw
// 32-byte object digest of the envelope (4.2, 6.1), the authenticator signs authenticatorData ‖ SHA-256(clientDataJSON),
// client data is parsed strictly with unknown members ignored (3), only the fixed 37-byte authenticator data header is
// read (no CBOR, F3), the algorithm is the one registered for the approver key (5.1), and a sign counter that doesn't
// increase is a warning, never a refusal (6.2 step 5, F2). The server, the executor and mmp-approve share it.
//
// Check order (pinned by the webauthn vectors): entry shape; key, key ID and role (6.2 step 1); client data
// (step 2: type, challenge, origin, crossOrigin); authenticator data (step 3: length, AT, ED, rpIdHash, UP, UV,
// BS without BE, device-bound); signature (step 4); counter (step 5).
package webauthn

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"slices"

	"mmp/common/canon"
	"mmp/common/ids"
	"mmp/common/refusal"
)

// Authenticator data flags (WebAuthn Level 3, 6.1).
const (
	FlagUP = 0x01
	FlagUV = 0x04
	FlagBE = 0x08
	FlagBS = 0x10
	FlagAT = 0x40
	FlagED = 0x80
)

// COSE algorithm numbers supported for approver keys (Common 6.2 step 4).
const (
	AlgES256 = -7
	AlgEdDSA = -8
	AlgRS256 = -257
)

// MinRSABits is the smallest RSA modulus accepted for RS256 (N84).
const MinRSABits = 2048

// HeaderLen is the fixed authenticator data header: rpIdHash (32), flags (1), signCount (4).
const HeaderLen = 37

// Kinds of approval, the keys of approval_rules.allowed (Common 6.4).
const (
	KindJob          = "job"
	KindBatch        = "batch"
	KindStanding     = "standing_approval"
	KindDeviceRecord = "device_record"
)

// B64 is base64url without padding, strict (non-zero trailing bits are refused).
var B64 = base64.RawURLEncoding.Strict()

// Entry is one signature entry with alg "webauthn" (Common 4.4); binary members are base64url strings.
type Entry struct {
	KeyID             string
	AuthenticatorData string
	ClientDataJSON    string
	Signature         string
	UserHandle        string // optional; must decode if present, not compared (N86)
	Sig               string // must be empty: a webauthn entry has no sig member (N86)
}

// Approver is a POLICY.approvers entry (Common 5.1).
type Approver struct {
	KeyID         string   `json:"key_id"`
	UserID        string   `json:"user_id"`
	DisplayName   string   `json:"display_name"`
	CredentialID  string   `json:"credential_id"`
	Alg           int      `json:"alg"`
	PublicKeySPKI string   `json:"public_key_spki"`
	DeviceBound   bool     `json:"device_bound"`
	AAGUID        string   `json:"aaguid,omitempty"`
	Roles         []string `json:"roles"`
}

// Rules is the part of POLICY.approval_rules (Common 6.4) that assertion verification needs. Distinct approvers,
// AAGUIDs (registration only, 6.6) and approval_max_age_s are checked by their callers.
type Rules struct {
	RPID               string              `json:"rp_id"`
	Origins            map[string][]string `json:"origins"`
	Allowed            map[string][]string `json:"allowed"`
	RequireDeviceBound bool                `json:"require_device_bound"`
}

// AllowedOrigins returns the origins allowed for kind: every origin of every source listed in allowed[kind].
func (r Rules) AllowedOrigins(kind string) []string {
	var out []string
	for _, src := range r.Allowed[kind] {
		out = append(out, r.Origins[src]...)
	}
	return out
}

// Request is what the verifier expects of one assertion.
type Request struct {
	Challenge     [32]byte // the envelope's object digest
	Kind          string   // KindJob, KindBatch, KindStanding or KindDeviceRecord
	Role          string   // approver role required: approve, request, standing or device_record
	StoredCounter uint32   // highest sign count seen for this credential (0 = none)
}

// Result of a valid assertion.
type Result struct {
	KeyID             string
	UserID            string
	Origin            string
	Flags             byte
	SignCount         uint32
	CounterRegression bool // W_COUNTER_REGRESSION: stored > 0 and the new count isn't greater
}

func fail(code refusal.Code, msg string) (Result, refusal.Code, error) {
	return Result{}, code, errors.New("webauthn: " + msg)
}

// VerifyAssertion checks one WebAuthn entry against the approvers and rules of the current policy (Common 6.2).
// Refusals are E_APPROVAL_INVALID, E_APPROVAL_ORIGIN or E_APPROVAL_NOT_DEVICE_BOUND.
func VerifyAssertion(e Entry, approvers []Approver, rules Rules, req Request) (Result, refusal.Code, error) {
	return verify(e, approvers, rules, req, false)
}

// LoginLabel is the domain label of the sign-in challenge (N97).
const LoginLabel = "MMP-LOGIN-v1"

// LoginChallenge is the sign-in challenge mmp-approve builds itself and the server recomputes (N97):
// SHA-256("MMP-LOGIN-v1" ‖ 0x00 ‖ nonce ‖ host). nonce is the server's 32 random bytes; host is the server name
// mmp-approve is configured with, printable ASCII without spaces, compared lowercased. An approval's challenge is
// the raw object digest, so a sign-in assertion can only become an approval through a SHA-256 preimage.
func LoginChallenge(nonce []byte, host string) ([32]byte, error) {
	if len(nonce) != 32 {
		return [32]byte{}, errors.New("webauthn: login nonce must be 32 bytes")
	}
	if host == "" {
		return [32]byte{}, errors.New("webauthn: empty login host")
	}
	b := make([]byte, 0, len(LoginLabel)+1+32+len(host))
	b = append(append(append(b, LoginLabel...), 0), nonce...)
	for i := 0; i < len(host); i++ {
		c := host[i]
		if c < 0x21 || c > 0x7e {
			return [32]byte{}, errors.New("webauthn: login host must be printable ASCII without spaces")
		}
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		b = append(b, c)
	}
	return sha256.Sum256(b), nil
}

// VerifyLogin checks a sign-in assertion (native mmp-approve or browser, D15, N97) for the credential in approvers:
// the challenge must be LoginChallenge(nonce, host), with the client data and authenticator data rules of
// VerifyAssertion, any origin listed in rules.Origins, no role and no device-bound rule (those are approval rules,
// 6.4, 6.6). Refusals use the approval codes (E_APPROVAL_INVALID, E_APPROVAL_ORIGIN); the server answers 401.
func VerifyLogin(e Entry, approvers []Approver, rules Rules, nonce []byte, host string, storedCounter uint32) (Result, refusal.Code, error) {
	ch, err := LoginChallenge(nonce, host)
	if err != nil {
		return Result{}, refusal.ApprovalInvalid, err
	}
	return verify(e, approvers, rules, Request{Challenge: ch, StoredCounter: storedCounter}, true)
}

func verify(e Entry, approvers []Approver, rules Rules, req Request, login bool) (Result, refusal.Code, error) {
	inv := refusal.ApprovalInvalid
	// 0. Entry shape.
	if e.AuthenticatorData == "" || e.ClientDataJSON == "" || e.Signature == "" {
		return fail(inv, "authenticator_data, client_data_json and signature are required")
	}
	if e.Sig != "" {
		return fail(inv, "a webauthn entry has no sig member")
	}
	ad, err1 := B64.DecodeString(e.AuthenticatorData)
	cdj, err2 := B64.DecodeString(e.ClientDataJSON)
	sig, err3 := B64.DecodeString(e.Signature)
	if err1 != nil || err2 != nil || err3 != nil {
		return fail(inv, "member is not unpadded base64url")
	}
	if e.UserHandle != "" {
		if _, err := B64.DecodeString(e.UserHandle); err != nil {
			return fail(inv, "user_handle is not unpadded base64url")
		}
	}

	// 1. Key and role.
	i := slices.IndexFunc(approvers, func(a Approver) bool { return a.KeyID == e.KeyID })
	if i < 0 {
		return fail(inv, "unknown approver key")
	}
	who := approvers[i]
	cred, err := B64.DecodeString(who.CredentialID)
	if err != nil || ids.WebAuthnKeyID(cred) != who.KeyID { // N82
		return fail(inv, "approver key_id is not derived from its credential_id")
	}
	if !login && !slices.Contains(who.Roles, req.Role) {
		return fail(inv, "role not granted to this approver")
	}

	// 2. Client data: strict parse (duplicates, floats, depth refused), unknown members ignored, exact names (N79).
	v, err := canon.Parse(cdj)
	if err != nil {
		return fail(inv, "client data: "+err.Error())
	}
	cd, ok := v.(map[string]any)
	if !ok {
		return fail(inv, "client data is not an object")
	}
	if t, _ := cd["type"].(string); t != "webauthn.get" {
		return fail(inv, "client data type is not webauthn.get")
	}
	if c, _ := cd["challenge"].(string); c != B64.EncodeToString(req.Challenge[:]) {
		return fail(inv, "challenge is not this object's digest")
	}
	origin, _ := cd["origin"].(string)
	allowed := rules.AllowedOrigins(req.Kind)
	if login {
		allowed = nil
		for _, o := range rules.Origins { // D15: sign-in accepts the browser origin and mmp-approve:
			allowed = append(allowed, o...)
		}
	}
	if _, isStr := cd["origin"].(string); !isStr || !slices.Contains(allowed, origin) {
		return fail(refusal.ApprovalOrigin, "origin not allowed for this kind")
	}
	if co, present := cd["crossOrigin"]; present { // N81
		if b, isBool := co.(bool); !isBool || b {
			return fail(refusal.ApprovalOrigin, "crossOrigin must be absent or false")
		}
	}

	// 3. Authenticator data: the fixed header only.
	if len(ad) < HeaderLen {
		return fail(inv, "authenticator data shorter than 37 bytes")
	}
	flags := ad[32]
	if flags&FlagAT != 0 {
		return fail(inv, "attested credential data in an assertion")
	}
	if (flags&FlagED != 0) != (len(ad) > HeaderLen) { // N80
		return fail(inv, "extension data and the ED flag disagree")
	}
	if rp := sha256.Sum256([]byte(rules.RPID)); string(ad[:32]) != string(rp[:]) {
		return fail(inv, "rpIdHash is not SHA-256(rp_id)")
	}
	if flags&FlagUP == 0 {
		return fail(inv, "user presence (UP) not set")
	}
	if flags&FlagUV == 0 {
		return fail(inv, "user verification (UV) not set")
	}
	if flags&FlagBS != 0 && flags&FlagBE == 0 { // N83
		return fail(inv, "BS set without BE")
	}
	if rules.RequireDeviceBound && !login {
		if !who.DeviceBound {
			return fail(refusal.ApprovalNotDeviceBound, "approver key not registered as device-bound")
		}
		if flags&(FlagBE|FlagBS) != 0 {
			return fail(refusal.ApprovalNotDeviceBound, "backup eligible or backed up")
		}
	}

	// 4. Signature over authenticatorData || SHA-256(clientDataJSON) with the registered algorithm.
	cdh := sha256.Sum256(cdj)
	msg := append(append(make([]byte, 0, len(ad)+32), ad...), cdh[:]...)
	if err := checkSignature(who, msg, sig); err != nil {
		return fail(inv, err.Error())
	}

	// 5. Sign counter (F2).
	count := binary.BigEndian.Uint32(ad[33:37])
	return Result{
		KeyID: who.KeyID, UserID: who.UserID, Origin: origin, Flags: flags, SignCount: count,
		CounterRegression: req.StoredCounter > 0 && count <= req.StoredCounter,
	}, refusal.OK, nil
}

func checkSignature(who Approver, msg, sig []byte) error {
	der, err := B64.DecodeString(who.PublicKeySPKI)
	if err != nil {
		return errors.New("public key is not base64url")
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return errors.New("public key: " + err.Error())
	}
	switch who.Alg {
	case AlgES256:
		k, ok := pub.(*ecdsa.PublicKey)
		if !ok || k.Curve != elliptic.P256() { // N84
			return errors.New("ES256 needs a P-256 key")
		}
		h := sha256.Sum256(msg)
		if !ecdsa.VerifyASN1(k, h[:], sig) { // strict DER only
			return errors.New("ES256 signature invalid")
		}
	case AlgEdDSA:
		k, ok := pub.(ed25519.PublicKey)
		if !ok {
			return errors.New("EdDSA needs an Ed25519 key")
		}
		if len(sig) != ed25519.SignatureSize || !ed25519.Verify(k, msg, sig) {
			return errors.New("EdDSA signature invalid")
		}
	case AlgRS256:
		k, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("RS256 needs an RSA key")
		}
		if k.N.BitLen() < MinRSABits {
			return errors.New("RSA key below 2048 bits")
		}
		h := sha256.Sum256(msg)
		if len(sig) != k.Size() || rsa.VerifyPKCS1v15(k, crypto.SHA256, h[:], sig) != nil {
			return errors.New("RS256 signature invalid")
		}
	default:
		return errors.New("unsupported COSE algorithm")
	}
	return nil
}

// Purpose returns the approval kind and the approver role an envelope of type typ needs (Common 4.3, 5.9, 6.4; N85):
// APPROVAL → job or batch by its subject, role from its payload (and its user_id, which must be the key's approver);
// STANDING_APPROVAL → standing_approval / standing; DEVICE_RECORD → device_record / device_record.
// ok is false for types that take no approver signatures.
func Purpose(typ string, payload []byte) (kind, role, userID string, ok bool, code refusal.Code, err error) {
	switch typ {
	case "STANDING_APPROVAL":
		return KindStanding, "standing", "", true, refusal.OK, nil
	case "DEVICE_RECORD":
		return KindDeviceRecord, "device_record", "", true, refusal.OK, nil
	case "APPROVAL":
	default:
		return "", "", "", false, refusal.OK, nil
	}
	v, err := canon.Parse(payload)
	if err != nil {
		return "", "", "", true, refusal.NonCanonical, err
	}
	p, _ := v.(map[string]any)
	role, _ = p["role"].(string)
	sub, isObj := p["subject"].(map[string]any)
	if (role != "approve" && role != "request") || !isObj {
		return "", "", "", true, refusal.Schema, errors.New("webauthn: approval role or subject")
	}
	_, hasJob := sub["job_digest"]
	_, hasRoot := sub["batch_root"]
	_, hasCount := sub["count"]
	switch {
	case hasJob && len(sub) == 1:
		kind = KindJob
	case hasRoot && hasCount && len(sub) == 2:
		kind = KindBatch
	default:
		return "", "", "", true, refusal.Schema, errors.New("webauthn: approval subject")
	}
	userID, _ = p["user_id"].(string)
	return kind, role, userID, true, refusal.OK, nil
}
