// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package authn

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	gowa "github.com/go-webauthn/webauthn/webauthn"

	"mmp/common/ids"
	"mmp/common/webauthn"
	"mmp/server/internal/audit"
	"mmp/server/internal/db"
)

type x509Pool = x509.CertPool

// waUser adapts a user to go-webauthn.
type waUser struct {
	u     *User
	creds []gowa.Credential
}

func (w waUser) WebAuthnID() []byte                     { return []byte(w.u.ID) }
func (w waUser) WebAuthnName() string                   { return w.u.Name }
func (w waUser) WebAuthnDisplayName() string            { return w.u.Name }
func (w waUser) WebAuthnCredentials() []gowa.Credential { return w.creds }
func (w waUser) WebAuthnIcon() string                   { return "" }

var _ gowa.User = waUser{}

func (s *Service) rp() (*gowa.WebAuthn, error) {
	return gowa.New(&gowa.Config{RPID: s.RPID, RPDisplayName: "ManageMyPrem " + s.RPID,
		RPOrigins: append([]string{NativeOrigin}, s.Origins...), Timeouts: gowa.TimeoutsConfig{
			Registration: gowa.TimeoutConfig{Enforce: true, Timeout: 2 * time.Minute, TimeoutUVD: 2 * time.Minute}}})
}

// ErrStepUp: the action needs a WebAuthn sign-in within the last 5 minutes (8.1 step-up).
var ErrStepUp = errors.New("authn: this needs a WebAuthn sign-in within the last 5 minutes (step-up)")

// Authority is who may register a credential for a user: a step-up session of that user, or a registration code.
type Authority struct {
	Session *Session
	Code    string
}

// RegisterBegin is the creation options (8.4 step 2): attestation direct, resident key discouraged, user
// verification required, ES256, EdDSA and RS256; existing credentials are excluded.
type RegisterBegin struct {
	ChallengeID string                                      `json:"challenge_id"`
	Options     protocol.PublicKeyCredentialCreationOptions `json:"public_key"`
}

func (s *Service) authorize(ctx context.Context, q db.Querier, userID string, a Authority) (string, error) {
	if a.Session != nil {
		if a.Session.UserID != userID {
			return "", errors.New("authn: a session registers credentials only for its own user")
		}
		if !a.Session.StepUp(s.now()) {
			return "", ErrStepUp
		}
		return "", nil
	}
	if a.Code == "" {
		return "", ErrUnauthorized
	}
	var purpose string
	var used sql.NullInt64
	var exp int64
	err := q.QueryRowContext(ctx, "SELECT purpose, used_at, expires_at FROM registration_codes WHERE code_hash = ? AND user_id = ?",
		a.Code, userID).Scan(&purpose, &used, &exp)
	if err != nil || used.Valid || exp < s.now() {
		return "", ErrUnauthorized
	}
	return purpose, nil
}

// RegPolicy is what the current POLICY says about approver keys (approval_rules, Common 6.4, 6.6).
type RegPolicy struct {
	RequireDeviceBound bool
	AllowedAAGUIDs     []string
}

// ErrAttestationRoots: the POLICY requires device-bound approver keys, and the server has no attestation roots to
// anchor an attestation to (N163, decided 21 Nov).
var ErrAttestationRoots = errors.New("authn: the POLICY has require_device_bound on, and registering an approver key then needs " +
	"admin.attestation_roots (authenticator attestation roots, e.g. from FIDO MDS3) in the server config")

// checkRoots refuses an approver key while require_device_bound is on and no attestation roots are configured.
func (s *Service) checkRoots(purpose string, rp RegPolicy) error {
	if purpose != "login" && rp.RequireDeviceBound && s.AttestationRoots == nil {
		return ErrAttestationRoots
	}
	return nil
}

// BeginRegistration starts registering a credential for userID with purpose login, approver or both.
func (s *Service) BeginRegistration(ctx context.Context, userID, purpose string, a Authority, rp RegPolicy) (*RegisterBegin, error) {
	if purpose != "login" && purpose != "approver" && purpose != "both" {
		return nil, fmt.Errorf("authn: purpose %q", purpose)
	}
	if err := CheckPurpose(ctx, s.DB, userID, purpose); err != nil { // N338
		return nil, err
	}
	if err := s.checkRoots(purpose, rp); err != nil {
		return nil, err
	}
	a.Code = codeKey(a.Code)
	codePurpose, err := s.authorize(ctx, s.DB, userID, a)
	if err != nil {
		return nil, err
	}
	if codePurpose != "" && codePurpose != purpose {
		return nil, fmt.Errorf("authn: the registration code is for purpose %s", codePurpose)
	}
	u, err := UserByID(ctx, s.DB, userID)
	if err != nil || u.State != "active" {
		return nil, ErrUnauthorized
	}
	wa, err := s.rp()
	if err != nil {
		return nil, err
	}
	excl, err := s.existing(ctx, userID)
	if err != nil {
		return nil, err
	}
	creation, session, err := wa.BeginRegistration(waUser{u: u}, gowa.WithConveyancePreference(protocol.PreferDirectAttestation),
		gowa.WithAuthenticatorSelection(protocol.AuthenticatorSelection{ResidentKey: protocol.ResidentKeyRequirementDiscouraged,
			UserVerification: protocol.VerificationRequired}),
		gowa.WithCredentialParameters([]protocol.CredentialParameter{
			{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES256},
			{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgEdDSA},
			{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgRS256}}),
		gowa.WithExclusions(excl))
	if err != nil {
		return nil, err
	}
	data, _ := json.Marshal(struct {
		Session gowa.SessionData `json:"session"`
		Purpose string           `json:"purpose"`
		Code    string           `json:"code,omitempty"`
	}{*session, purpose, a.Code})
	id := ids.NewUUIDv7()
	if _, err := s.DB.ExecContext(ctx, `INSERT INTO auth_challenges (challenge_id, purpose, user_id, nonce, data, expires_at)
		VALUES (?, 'register', ?, ?, ?, ?)`, id, userID, []byte(session.Challenge), data, s.now()+ChallengeTTL); err != nil {
		return nil, err
	}
	return &RegisterBegin{ChallengeID: id, Options: creation.Response}, nil
}

func (s *Service) existing(ctx context.Context, userID string) ([]protocol.CredentialDescriptor, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT credential_id FROM webauthn_credentials WHERE user_id = ?", userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []protocol.CredentialDescriptor
	for rows.Next() {
		var c string
		rows.Scan(&c)
		b, _ := webauthn.B64.DecodeString(c)
		out = append(out, protocol.CredentialDescriptor{Type: protocol.PublicKeyCredentialType, CredentialID: b})
	}
	return out, rows.Err()
}

// Credential is a registered credential as stored and reported.
type Credential struct {
	KeyID           string `json:"key_id"`
	UserID          string `json:"user_id"`
	CredentialID    string `json:"credential_id"`
	Alg             int    `json:"alg"`
	PublicKeySPKI   string `json:"public_key_spki"`
	AAGUID          string `json:"aaguid,omitempty"`
	AttestationFmt  string `json:"attestation_fmt"`
	AttestationType string `json:"attestation_type"` // none, self, basic (unanchored), anchored
	DeviceBound     bool   `json:"device_bound"`
	BackupEligible  bool   `json:"backup_eligible"`
	Purpose         string `json:"purpose"`
	InPolicyVersion int64  `json:"in_policy_version,omitempty"`
}

// FinishRegistration verifies the attestation (8.4 step 3) with go-webauthn: client data (webauthn.create,
// challenge, origin mmp-approve: or a configured browser origin), RP ID hash, UP and UV, the attestation statement
// (packed, tpm, fido-u2f, apple, android-key; none). device_bound is true only when the attestation is certificate
// based (and, with attestation roots configured, chains to one of them), BE is 0, and the AAGUID is allowed by the
// current POLICY's allowed_aaguids (if any). While the POLICY has require_device_bound on, an approver key needs
// configured attestation roots and counts only when its attestation chains to one of them (N163). The credential is stored pending: it can sign in (purpose login or
// both) but approves only once a POLICY lists it (step 5).
func (s *Service) FinishRegistration(ctx context.Context, challengeID string, response []byte, a Authority, rp RegPolicy) (*Credential, error) {
	allowedAAGUIDs := rp.AllowedAAGUIDs
	var userID string
	var data []byte
	res, err := s.DB.ExecContext(ctx, `UPDATE auth_challenges SET used_at = ? WHERE challenge_id = ? AND purpose = 'register'
		AND used_at IS NULL AND expires_at >= ?`, s.now(), challengeID, s.now())
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil, ErrUnauthorized
	}
	if err := s.DB.QueryRowContext(ctx, "SELECT user_id, data FROM auth_challenges WHERE challenge_id = ?", challengeID).Scan(&userID, &data); err != nil {
		return nil, err
	}
	var st struct {
		Session gowa.SessionData `json:"session"`
		Purpose string           `json:"purpose"`
		Code    string           `json:"code,omitempty"`
	}
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, err
	}
	a.Code = codeKey(a.Code)
	if _, err := s.authorize(ctx, s.DB, userID, a); err != nil {
		return nil, err
	}
	if st.Code != "" && st.Code != a.Code {
		return nil, ErrUnauthorized
	}
	if err := s.checkRoots(st.Purpose, rp); err != nil {
		return nil, err
	}
	u, err := UserByID(ctx, s.DB, userID)
	if err != nil {
		return nil, err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(response)
	if err != nil {
		return nil, fmt.Errorf("authn: registration response: %v", errDetail(err))
	}
	wa, err := s.rp()
	if err != nil {
		return nil, err
	}
	gc, err := wa.CreateCredential(waUser{u: u}, st.Session, parsed)
	if err != nil {
		return nil, fmt.Errorf("authn: attestation refused: %v", errDetail(err))
	}
	spki, alg, err := spkiOf(gc.PublicKey)
	if err != nil {
		return nil, err
	}
	c := &Credential{KeyID: ids.WebAuthnKeyID(gc.ID), UserID: userID, CredentialID: webauthn.B64.EncodeToString(gc.ID), Alg: alg,
		PublicKeySPKI: webauthn.B64.EncodeToString(spki), AttestationFmt: gc.AttestationType, BackupEligible: gc.Flags.BackupEligible,
		Purpose: st.Purpose}
	if aa := gc.Authenticator.AAGUID; len(aa) == 16 && !bytes.Equal(aa, make([]byte, 16)) {
		c.AAGUID = fmt.Sprintf("%x-%x-%x-%x-%x", aa[0:4], aa[4:6], aa[6:8], aa[8:10], aa[10:16])
	}
	c.AttestationType = s.attestationType(parsed)
	c.DeviceBound = (c.AttestationType == "anchored" || c.AttestationType == "basic" && s.AttestationRoots == nil) &&
		!gc.Flags.BackupEligible && !gc.Flags.BackupState && (len(allowedAAGUIDs) == 0 || slices.Contains(allowedAAGUIDs, c.AAGUID))
	err = db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
		if a.Code != "" {
			r, err := tx.ExecContext(ctx, "UPDATE registration_codes SET used_at = ? WHERE code_hash = ? AND used_at IS NULL", s.now(), a.Code)
			if err != nil {
				return err
			}
			if n, _ := r.RowsAffected(); n != 1 {
				return ErrUnauthorized
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO webauthn_credentials (key_id, user_id, credential_id, alg, public_key_spki, aaguid,
			attestation_fmt, attestation_type, device_bound, backup_eligible, sign_count, purpose, created_at)
			VALUES (?, ?, ?, ?, ?, NULLIF(?, ''), ?, ?, ?, ?, ?, ?, NOW(6))`, c.KeyID, userID, c.CredentialID, c.Alg, spki, c.AAGUID,
			c.AttestationFmt, c.AttestationType, c.DeviceBound, c.BackupEligible, gc.Authenticator.SignCount, c.Purpose); err != nil {
			return err
		}
		return audit.Append(ctx, tx, "user:"+userID, "credential.register", c.KeyID, map[string]any{"purpose": c.Purpose,
			"attestation": c.AttestationFmt + "/" + c.AttestationType, "device_bound": c.DeviceBound, "aaguid": c.AAGUID, "by_code": a.Code != ""})
	})
	if err != nil {
		return nil, err
	}
	return c, nil
}

// attestationType classifies the verified statement: none, self (packed without x5c), basic (certificate chain
// not anchored), anchored (chains to the configured attestation roots).
func (s *Service) attestationType(p *protocol.ParsedCredentialCreationData) string {
	ao := p.Response.AttestationObject
	if ao.Format == "none" {
		return "none"
	}
	x5c, ok := ao.AttStatement["x5c"].([]any)
	if !ok || len(x5c) == 0 {
		if ao.Format == "tpm" {
			return "basic" // tpm always carries x5c (AIK); missing means a malformed statement go-webauthn refused
		}
		return "self"
	}
	if s.AttestationRoots == nil {
		return "basic"
	}
	var chain []*x509.Certificate
	for _, c := range x5c {
		b, _ := c.([]byte)
		cert, err := x509.ParseCertificate(b)
		if err != nil {
			return "basic"
		}
		chain = append(chain, cert)
	}
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	if _, err := chain[0].Verify(x509.VerifyOptions{Roots: s.AttestationRoots, Intermediates: inter,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return "basic"
	}
	return "anchored"
}

// spkiOf converts a COSE credential public key to SPKI DER and its COSE alg (Common F3).
func spkiOf(cose []byte) ([]byte, int, error) {
	k, err := webauthncose.ParsePublicKey(cose)
	if err != nil {
		return nil, 0, err
	}
	var pub any
	var alg int
	switch key := k.(type) {
	case webauthncose.EC2PublicKeyData:
		if key.Algorithm != int64(webauthncose.AlgES256) {
			return nil, 0, fmt.Errorf("authn: EC2 alg %d not supported", key.Algorithm)
		}
		pub, alg = &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(key.XCoord), Y: new(big.Int).SetBytes(key.YCoord)}, webauthn.AlgES256
	case webauthncose.OKPPublicKeyData:
		if len(key.XCoord) != ed25519.PublicKeySize {
			return nil, 0, errors.New("authn: OKP key is not Ed25519")
		}
		pub, alg = ed25519.PublicKey(key.XCoord), webauthn.AlgEdDSA
	case webauthncose.RSAPublicKeyData:
		if key.Algorithm != int64(webauthncose.AlgRS256) {
			return nil, 0, fmt.Errorf("authn: RSA alg %d not supported", key.Algorithm)
		}
		e := new(big.Int).SetBytes(key.Exponent)
		pub, alg = &rsa.PublicKey{N: new(big.Int).SetBytes(key.Modulus), E: int(e.Int64())}, webauthn.AlgRS256
	default:
		return nil, 0, fmt.Errorf("authn: key type %T not supported", k)
	}
	b, err := x509.MarshalPKIXPublicKey(pub)
	return b, alg, err
}

func errDetail(err error) string {
	var pe *protocol.Error
	if errors.As(err, &pe) {
		return pe.Details + " " + pe.DevInfo
	}
	return err.Error()
}

// Credentials lists a user's credentials (all users when userID is empty).
func Credentials(ctx context.Context, q db.Querier, userID string) ([]Credential, error) {
	query := `SELECT key_id, user_id, credential_id, alg, public_key_spki, COALESCE(aaguid, ''), attestation_fmt, attestation_type,
		device_bound, backup_eligible, purpose, COALESCE(in_policy_version, 0) FROM webauthn_credentials`
	args := []any{}
	if userID != "" {
		query += " WHERE user_id = ?"
		args = append(args, userID)
	}
	rows, err := q.QueryContext(ctx, query+" ORDER BY created_at", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Credential
	for rows.Next() {
		var c Credential
		var spki []byte
		if err := rows.Scan(&c.KeyID, &c.UserID, &c.CredentialID, &c.Alg, &spki, &c.AAGUID, &c.AttestationFmt, &c.AttestationType,
			&c.DeviceBound, &c.BackupEligible, &c.Purpose, &c.InPolicyVersion); err != nil {
			return nil, err
		}
		c.PublicKeySPKI = webauthn.B64.EncodeToString(spki)
		out = append(out, c)
	}
	return out, rows.Err()
}

// codeKey is the stored form of a registration code: the SHA-256 (hex) of its 32 raw bytes; "" for no or a
// malformed code.
func codeKey(code string) string {
	if code == "" {
		return ""
	}
	raw, err := hex.DecodeString(code)
	if err != nil || len(raw) != 32 {
		return "invalid"
	}
	return hashHex(raw)
}
