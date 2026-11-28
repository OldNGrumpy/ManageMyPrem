// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package tlsid holds the agent's TLS identity (LLD Client 2.1: /var/lib/mmp-agent/tls.key, tls.crt, chain.crt,
// agent.json) and builds the client TLS config: TLS 1.3, the device certificate, and server validation against the
// installer pin until a POLICY is installed, then only POLICY.server_tls_cas (D4, D21). The system trust store is
// never used, and the agent never falls back to the pin on its own.
package tlsid

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"crypto"
	"encoding/base64"
	"encoding/pem"
	"mmp/client/internal/cngkey"
	"mmp/client/trust"
	"mmp/common/payload"
)

// Identity is the agent's certificate and key.
type Identity struct {
	Cert     tls.Certificate
	DeviceID string
	// KeyRef names the CNG key when the key isn't a file (Windows, N173): <key>ref (tls.keyref) instead of tls.key.
	KeyRef *cngkey.Ref
}

// Load reads the identity from dir.
func Load(dir string) (*Identity, error) {
	return LoadFiles(dir, "tls.crt", "tls.key")
}

// LoadFiles reads the identity from the named certificate and key in dir (renewal: tls.next.crt, tls.next.key). A
// key reference <keyName>ref (tls.keyref, Windows since slice 12, N173) wins over the key file: the key is then a CNG
// key opened by name.
func LoadFiles(dir, certName, keyName string) (*Identity, error) {
	var cert tls.Certificate
	var ref *cngkey.Ref
	if rb, err := os.ReadFile(filepath.Join(dir, keyName+"ref")); err == nil {
		if ref, err = cngkey.ParseRef(rb); err != nil {
			return nil, err
		}
		if cert, err = cngCertificate(filepath.Join(dir, certName), ref); err != nil {
			return nil, err
		}
	} else if cert, err = tls.LoadX509KeyPair(filepath.Join(dir, certName), filepath.Join(dir, keyName)); err != nil {
		return nil, err
	}
	var a struct {
		DeviceID string `json:"device_id"`
	}
	b, err := os.ReadFile(filepath.Join(dir, "agent.json"))
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &a); err != nil {
		return nil, err
	}
	return &Identity{Cert: cert, DeviceID: a.DeviceID, KeyRef: ref}, nil
}

// cngCertificate pairs the certificate file with the CNG key, checking they belong together.
func cngCertificate(certPath string, ref *cngkey.Ref) (tls.Certificate, error) {
	var out tls.Certificate
	b, err := os.ReadFile(certPath)
	if err != nil {
		return out, err
	}
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" {
			out.Certificate = append(out.Certificate, blk.Bytes)
		}
	}
	if len(out.Certificate) == 0 {
		return out, errors.New("tlsid: no certificate in " + certPath)
	}
	leaf, err := x509.ParseCertificate(out.Certificate[0])
	if err != nil {
		return out, err
	}
	k, err := cngkey.Open(ref)
	if err != nil {
		return out, err
	}
	if pk, ok := leaf.PublicKey.(interface{ Equal(crypto.PublicKey) bool }); !ok || !pk.Equal(k.Public()) {
		return out, fmt.Errorf("tlsid: %s doesn't hold the public key of CNG key %s", certPath, ref.Name)
	}
	out.PrivateKey, out.Leaf = k, leaf
	return out, nil
}

// SPKI is the base64url SPKI DER of the identity's public key, for the status op (N149); "" without a certificate.
func (id *Identity) SPKI() string {
	c := id.Leaf()
	if c == nil {
		return ""
	}
	b, err := x509.MarshalPKIXPublicKey(c.PublicKey)
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// BootstrapConfig is the TLS config for the enrollment listener (LLD Client 3): no client certificate, the server
// validated against the installer pin in trust.json only (D21).
func BootstrapConfig(tf *trust.File) (*tls.Config, error) {
	return Config(&Identity{}, tf, nil)
}

// Serial is the identity certificate's serial in device_certs form (lowercase hex), "" without one.
func (id *Identity) Serial() string {
	if c := id.Leaf(); c != nil {
		return fmt.Sprintf("%x", c.SerialNumber)
	}
	return ""
}

// Leaf parses the identity certificate (nil without one).
func (id *Identity) Leaf() *x509.Certificate {
	if id == nil || len(id.Cert.Certificate) == 0 {
		return nil
	}
	c, err := x509.ParseCertificate(id.Cert.Certificate[0])
	if err != nil {
		return nil
	}
	return c
}

// Config builds the client TLS config. policyCAs is the held POLICY's server_tls_cas (versions op); empty means no
// POLICY is installed yet and the installer pin from trust.json applies (bootstrap).
func Config(id *Identity, tf *trust.File, policyCAs []payload.TLSCA) (*tls.Config, error) {
	list := policyCAs
	if len(list) == 0 {
		list = []payload.TLSCA{tf.ServerTLSCA}
	}
	cas, err := trust.CAs(list)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	for _, c := range cas {
		pool.AddCert(c)
	}
	if tf.ServerName == "" {
		return nil, errors.New("tlsid: no server name")
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: tf.ServerName, NextProtos: []string{"h2", "http/1.1"}}
	if len(id.Cert.Certificate) > 0 {
		cfg.Certificates = []tls.Certificate{id.Cert}
	}
	return cfg, nil
}
