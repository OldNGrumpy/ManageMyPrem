// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package agentapi_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"testing"

	"mmp/server/internal/ca"
)

func issue(t *testing.T, a *ca.Authority, id string) (*ecdsa.PrivateKey, *x509.Certificate) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c, err := a.IssueDevice(&k.PublicKey, id)
	if err != nil {
		t.Fatal(err)
	}
	return k, c
}
