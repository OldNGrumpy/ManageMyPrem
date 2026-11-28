// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build mmptest

package approveclient

// The soft backend is TEST ONLY: it links mmp/common/testauthn, a software authenticator whose key sits in a file.
// It exists only in builds with the tag mmptest (the end-to-end test); release builds never contain it
// (TestReleaseBuildHasNoTestAuthenticator in cmd/mmp-approve).

import (
	"bytes"
	"errors"
	"os"
	"slices"

	"mmp/common/testauthn"
	"mmp/common/webauthn"
)

func init() { register("soft", openSoft) }

type softBackend struct{ path string }

func openSoft(o Options) (Backend, error) {
	if o.SoftFile == "" {
		return nil, errors.New("approveclient: the soft backend needs a soft_file")
	}
	return &softBackend{o.SoftFile}, nil
}

func (s *softBackend) Name() string { return "soft (TEST-ONLY software authenticator " + s.path + ")" }

func (s *softBackend) Assert(rpID string, cdj []byte, allow [][]byte) (*Assertion, error) {
	a, err := testauthn.Load(s.path)
	if err != nil {
		return nil, err
	}
	if len(allow) > 0 && !slices.ContainsFunc(allow, func(c []byte) bool { return bytes.Equal(c, a.CredentialID) }) {
		return nil, errors.New("approveclient: the soft authenticator holds none of the allowed credentials")
	}
	ad, sig, err := a.AssertClientData(rpID, cdj)
	if err != nil {
		return nil, err
	}
	if err := a.Save(s.path); err != nil {
		return nil, err
	}
	return &Assertion{CredentialID: a.CredentialID, AuthenticatorData: ad, Signature: sig}, nil
}

// Create makes a new software credential and saves it. MMP_APPROVE_SOFT_ATTESTATION=packed gives "packed"
// attestation with a throwaway test CA (unanchored); otherwise "none". MMP_APPROVE_SOFT_SYNCED=1 makes it behave
// like a synced passkey (BE=1).
func (s *softBackend) Create(rpID, rpName string, user User, cdj []byte, algs []int, exclude [][]byte) (*Attestation, error) {
	if _, err := os.Stat(s.path); err == nil {
		return nil, errors.New("approveclient: the soft authenticator file exists already")
	}
	alg := webauthn.AlgES256
	if len(algs) > 0 {
		alg = algs[0]
	}
	a, err := testauthn.New(alg)
	if err != nil {
		return nil, err
	}
	a.BackupEligible = os.Getenv("MMP_APPROVE_SOFT_SYNCED") == "1"
	var ca *testauthn.TestCA
	if os.Getenv("MMP_APPROVE_SOFT_ATTESTATION") == "packed" {
		if ca, err = testauthn.NewTestCA(); err != nil {
			return nil, err
		}
	}
	r, err := a.CreateClientData(rpID, cdj, ca)
	if err != nil {
		return nil, err
	}
	if err := a.Save(s.path); err != nil {
		return nil, err
	}
	return &Attestation{CredentialID: r.CredentialID, AttestationObject: r.AttestationObject}, nil
}
