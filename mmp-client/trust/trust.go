// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package trust reads /etc/mmp/trust.json (LLD Client 2.1): pinned trust root key IDs, the server TLS CA pin
// (D4), the installation ID and the agent API URL. It comes from the installer, never from the server.
package trust

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"os"

	"mmp/common/canon"
	"mmp/common/ids"
	"mmp/common/payload"
)

type File struct {
	InstallationID  string        `json:"installation_id"`
	TrustRootKeyIDs []string      `json:"trust_root_key_ids"`
	ServerTLSCA     payload.TLSCA `json:"server_tls_ca"`
	ServerName      string        `json:"server_name"`
	AgentURL        string        `json:"agent_url"`
	EnrollURL       string        `json:"enroll_url"`
}

// Load reads and checks trust.json.
func Load(path string) (*File, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f File
	if err := canon.Decode(b, &f); err != nil {
		return nil, err
	}
	if !ids.ValidUUIDv7(f.InstallationID) || len(f.TrustRootKeyIDs) == 0 || f.ServerName == "" || f.AgentURL == "" {
		return nil, errors.New("trust: installation_id, trust_root_key_ids, server_name and agent_url are required")
	}
	if _, err := CAs([]payload.TLSCA{f.ServerTLSCA}); err != nil {
		return nil, err
	}
	return &f, nil
}

// CAs parses server TLS CA entries, each checked against its own SPKI pin (Common 5.1 server_tls_cas, D4).
func CAs(list []payload.TLSCA) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for _, e := range list {
		der, err := base64.RawURLEncoding.DecodeString(e.Cert)
		if err != nil {
			return nil, err
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		h := sha256.Sum256(c.RawSubjectPublicKeyInfo)
		if ids.FormatDigest(h[:]) != e.SPKISHA256 {
			return nil, errors.New("trust: server TLS CA doesn't match its SPKI pin")
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("trust: no server TLS CA")
	}
	return out, nil
}
