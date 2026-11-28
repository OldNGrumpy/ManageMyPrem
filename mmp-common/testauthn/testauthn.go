// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package testauthn is a SOFTWARE WEBAUTHN AUTHENTICATOR FOR TESTS ONLY. Its private key sits in memory or in a
// plain file. It produces real assertions (ES256, EdDSA, RS256) with client data in both forms MMP accepts, the
// native mmp-approve form (origin "mmp-approve:") and the browser form (an https origin, crossOrigin false and an
// extra member as Chrome adds), and real registrations (attestation "none", or "packed" with an x5c chain from a
// throwaway test CA) that go-webauthn verifies.
//
// No release binary may import it: mmp-approve links it only with the build tag mmptest, and a test in
// mmp-server/cmd/mmp-approve fails if the release build's dependencies include this package. CI has no
// authenticator; real hardware is tested by hand (the slice-2b build notes).
package testauthn

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"time"

	"mmp/common/cborenc"
	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/webauthn"
)

// NativeOrigin is mmp-approve's client data origin (Common 6.3).
const NativeOrigin = "mmp-approve:"

// Authenticator is one software credential.
type Authenticator struct {
	CredentialID []byte `json:"credential_id"`
	Alg          int    `json:"alg"` // COSE: -7, -8, -257
	PKCS8        []byte `json:"private_key_pkcs8"`
	Counter      uint32 `json:"counter"`
	AAGUID       []byte `json:"aaguid"`
	// BackupEligible makes it behave like a synced passkey (BE, and BS, set).
	BackupEligible bool `json:"backup_eligible"`
	// Browser makes client data look like a browser's: crossOrigin false and an extra member.
	Browser bool `json:"browser"`
	// NoUV drops the user-verification flag (tests of the UV rule).
	NoUV bool `json:"no_uv"`
}

// New creates a credential with a random ID and AAGUID.
func New(alg int) (*Authenticator, error) {
	var priv any
	var err error
	switch alg {
	case webauthn.AlgES256:
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case webauthn.AlgEdDSA:
		_, priv, err = ed25519.GenerateKey(rand.Reader)
	case webauthn.AlgRS256:
		priv, err = rsa.GenerateKey(rand.Reader, 2048)
	default:
		return nil, errors.New("testauthn: unsupported alg")
	}
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	a := &Authenticator{CredentialID: rnd(32), Alg: alg, PKCS8: der, AAGUID: rnd(16)}
	return a, nil
}

// MustNew is New for tests.
func MustNew(alg int) *Authenticator {
	a, err := New(alg)
	if err != nil {
		panic(err)
	}
	return a
}

func rnd(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func (a *Authenticator) signer() crypto.Signer {
	k, err := x509.ParsePKCS8PrivateKey(a.PKCS8)
	if err != nil {
		panic(err)
	}
	return k.(crypto.Signer)
}

// SPKI is the public key as SubjectPublicKeyInfo DER (POLICY.approvers public_key_spki, Common F3).
func (a *Authenticator) SPKI() []byte {
	b, err := x509.MarshalPKIXPublicKey(a.signer().Public())
	if err != nil {
		panic(err)
	}
	return b
}

// KeyID is "wa:" of the credential ID.
func (a *Authenticator) KeyID() string { return ids.WebAuthnKeyID(a.CredentialID) }

// Approver is the POLICY.approvers entry for this credential.
func (a *Authenticator) Approver(userID, name string, deviceBound bool, roles ...string) webauthn.Approver {
	return webauthn.Approver{KeyID: a.KeyID(), UserID: userID, DisplayName: name, CredentialID: webauthn.B64.EncodeToString(a.CredentialID),
		Alg: a.Alg, PublicKeySPKI: webauthn.B64.EncodeToString(a.SPKI()), DeviceBound: deviceBound, Roles: roles}
}

// ClientData builds client data JSON for typ ("webauthn.get" or "webauthn.create").
func (a *Authenticator) ClientData(typ string, challenge []byte, origin string) []byte {
	m := map[string]any{"type": typ, "challenge": webauthn.B64.EncodeToString(challenge), "origin": origin}
	if a.Browser {
		m["crossOrigin"] = false
		m["other_keys_can_be_added_here"] = "do not compare clientDataJSON against a template"
	}
	b, _ := json.Marshal(m)
	return b
}

func (a *Authenticator) flags(extra byte) byte {
	f := byte(webauthn.FlagUP | webauthn.FlagUV)
	if a.NoUV {
		f &^= webauthn.FlagUV
	}
	if a.BackupEligible {
		f |= webauthn.FlagBE | webauthn.FlagBS
	}
	return f | extra
}

func (a *Authenticator) sign(msg []byte) ([]byte, error) {
	k := a.signer()
	if a.Alg == webauthn.AlgEdDSA {
		return k.Sign(rand.Reader, msg, crypto.Hash(0))
	}
	h := sha256.Sum256(msg)
	return k.Sign(rand.Reader, h[:], crypto.SHA256) // ES256: ASN.1 DER; RS256: PKCS #1 v1.5
}

// Assert returns a signature entry over challenge for rpID and origin. The counter rises by one.
func (a *Authenticator) Assert(rpID, origin string, challenge []byte) (envelope.Sig, error) {
	cdj := a.ClientData("webauthn.get", challenge, origin)
	ad, sig, err := a.AssertClientData(rpID, cdj)
	if err != nil {
		return envelope.Sig{}, err
	}
	return envelope.Sig{Alg: "webauthn", KeyID: a.KeyID(), AuthenticatorData: envelope.B64.EncodeToString(ad),
		ClientDataJSON: envelope.B64.EncodeToString(cdj), Signature: envelope.B64.EncodeToString(sig)}, nil
}

// AssertClientData signs client data JSON the caller built (as mmp-approve does, Common 6.3) and returns the
// authenticator data and the signature. The counter rises by one.
func (a *Authenticator) AssertClientData(rpID string, cdj []byte) (authData, sig []byte, err error) {
	a.Counter++
	rp := sha256.Sum256([]byte(rpID))
	ad := make([]byte, webauthn.HeaderLen)
	copy(ad, rp[:])
	ad[32] = a.flags(0)
	binary.BigEndian.PutUint32(ad[33:], a.Counter)
	cdh := sha256.Sum256(cdj)
	sig, err = a.sign(append(append([]byte{}, ad...), cdh[:]...))
	return ad, sig, err
}

// SignEnvelope adds an approver signature to env: the challenge is its object digest (Common 6.1).
func (a *Authenticator) SignEnvelope(env *envelope.Envelope, rpID, origin string) error {
	p, err := envelope.B64.DecodeString(env.Payload)
	if err != nil {
		return err
	}
	d := sha256.Sum256(envelope.ObjectBytes(env.Type, env.Ver, env.InstallationID, p))
	s, err := a.Assert(rpID, origin, d[:])
	if err != nil {
		return err
	}
	env.Sigs = append(env.Sigs, s)
	return nil
}

// COSEKey is the credential public key in COSE form (RFC 9053), as it appears in attested credential data.
func (a *Authenticator) COSEKey() []byte {
	var m cborenc.Map
	switch pub := a.signer().Public().(type) {
	case *ecdsa.PublicKey:
		x, y := make([]byte, 32), make([]byte, 32)
		pub.X.FillBytes(x)
		pub.Y.FillBytes(y)
		m = cborenc.Map{{1, 2}, {3, -7}, {-1, 1}, {-2, x}, {-3, y}}
	case ed25519.PublicKey:
		m = cborenc.Map{{1, 1}, {3, -8}, {-1, 6}, {-2, []byte(pub)}}
	case *rsa.PublicKey:
		m = cborenc.Map{{1, 3}, {3, -257}, {-1, pub.N.Bytes()}, {-2, big.NewInt(int64(pub.E)).Bytes()}}
	}
	b, _ := cborenc.Marshal(m)
	return b
}

// Registration is what a create() ceremony returns.
type Registration struct {
	CredentialID      []byte
	ClientDataJSON    []byte
	AttestationObject []byte
	AuthenticatorData []byte
}

// TestCA is a throwaway attestation CA for "packed" attestation.
type TestCA struct {
	Cert *x509.Certificate
	Key  *ecdsa.PrivateKey
}

// NewTestCA makes an attestation root.
func NewTestCA() (*TestCA, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "MMP TEST attestation root (never trust)"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		return nil, err
	}
	c, _ := x509.ParseCertificate(der)
	return &TestCA{Cert: c, Key: k}, nil
}

var oidAAGUID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 45724, 1, 1, 4}

// Create registers the credential for rpID: client data of type webauthn.create over challenge, authenticator data
// with attested credential data (AT), and an attestation object with fmt "none" (ca nil) or "packed" with an x5c
// certificate issued by ca for this authenticator's AAGUID.
func (a *Authenticator) Create(rpID, origin string, challenge []byte, ca *TestCA) (*Registration, error) {
	return a.CreateClientData(rpID, a.ClientData("webauthn.create", challenge, origin), ca)
}

// CreateClientData is Create over client data JSON the caller built.
func (a *Authenticator) CreateClientData(rpID string, cdj []byte, ca *TestCA) (*Registration, error) {
	rp := sha256.Sum256([]byte(rpID))
	ad := append([]byte{}, rp[:]...)
	ad = append(ad, a.flags(webauthn.FlagAT))
	ad = binary.BigEndian.AppendUint32(ad, a.Counter)
	ad = append(ad, a.AAGUID...)
	ad = binary.BigEndian.AppendUint16(ad, uint16(len(a.CredentialID)))
	ad = append(ad, a.CredentialID...)
	ad = append(ad, a.COSEKey()...)
	cdh := sha256.Sum256(cdj)
	att := cborenc.Map{{"fmt", "none"}, {"attStmt", cborenc.Map{}}, {"authData", ad}}
	if ca != nil {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		ext, _ := asn1.Marshal(a.AAGUID)
		tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()),
			Subject: pkix.Name{Country: []string{"SE"}, Organization: []string{"MMP test vendor"},
				OrganizationalUnit: []string{"Authenticator Attestation"}, CommonName: "MMP TEST authenticator"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), BasicConstraintsValid: true,
			ExtraExtensions: []pkix.Extension{{Id: oidAAGUID, Value: ext}}}
		der, err := x509.CreateCertificate(rand.Reader, tpl, ca.Cert, &k.PublicKey, ca.Key)
		if err != nil {
			return nil, err
		}
		h := sha256.Sum256(append(append([]byte{}, ad...), cdh[:]...))
		sig, err := ecdsa.SignASN1(rand.Reader, k, h[:])
		if err != nil {
			return nil, err
		}
		att = cborenc.Map{{"fmt", "packed"}, {"attStmt", cborenc.Map{{"alg", -7}, {"sig", sig}, {"x5c", []any{der}}}}, {"authData", ad}}
	}
	ao, err := cborenc.Marshal(att)
	if err != nil {
		return nil, err
	}
	return &Registration{CredentialID: a.CredentialID, ClientDataJSON: cdj, AttestationObject: ao, AuthenticatorData: ad}, nil
}

// Load reads an authenticator file written by Save.
func Load(path string) (*Authenticator, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var a Authenticator
	if err := json.Unmarshal(b, &a); err != nil {
		return nil, err
	}
	if len(a.CredentialID) == 0 || len(a.PKCS8) == 0 {
		return nil, errors.New("testauthn: bad file")
	}
	return &a, nil
}

// Save writes the authenticator (mode 0600; the counter must persist).
func (a *Authenticator) Save(path string) error {
	b, _ := json.MarshalIndent(a, "", "  ")
	return os.WriteFile(path, b, 0o600)
}
