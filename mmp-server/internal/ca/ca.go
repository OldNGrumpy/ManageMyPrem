// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package ca issues the X.509 certificates (LLD Server 3.2, 8.3): the device certificate profile (30 days, SAN URI
// urn:mmp:device:<id>, EKU clientAuth, ECDSA P-256 keys only, D32) and the client certificate checks of the agent
// listener. InitPKI creates the server TLS CA, the server certificate and the device CA (mmp-admin pki init); the
// keys are files readable by the server's user only. Keys sealed with systemd-creds/TPM2 or in PKCS#11 (3.3) come
// later (backlog).
package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"mmp/common/ids"

	"mmp/server/internal/secrets"
)

// DeviceURIPrefix is the SAN URI form of a device certificate.
const DeviceURIPrefix = "urn:mmp:device:"

// DeviceCertDays is the device certificate lifetime (8.3).
const DeviceCertDays = 30

// Authority is a CA certificate and its key.
type Authority struct {
	Cert *x509.Certificate
	Key  *ecdsa.PrivateKey
}

func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err)
	}
	return n.Add(n, big.NewInt(1))
}

// SerialHex is the device_certs.serial form of a certificate serial.
func SerialHex(c *x509.Certificate) string { return fmt.Sprintf("%x", c.SerialNumber) }

// SPKIDigest is the sha256: digest of a certificate's SubjectPublicKeyInfo.
func SPKIDigest(c *x509.Certificate) string {
	h := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return ids.FormatDigest(h[:])
}

// NewAuthority creates a self-signed ECDSA P-256 CA valid for ten years.
func NewAuthority(cn string) (*Authority, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tpl := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: cn}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	c, err := x509.ParseCertificate(der)
	return &Authority{c, key}, err
}

// IssueServer issues a TLS server certificate for names (DNS names or IPs), one year.
func (a *Authority) IssueServer(pub *ecdsa.PublicKey, names []string) (*x509.Certificate, error) {
	now := time.Now()
	tpl := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: names[0]}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else {
			tpl.DNSNames = append(tpl.DNSNames, n)
		}
	}
	return a.issue(tpl, pub)
}

// IssueDevice issues a device certificate (8.3): 30 days, SAN URI urn:mmp:device:<id>, EKU clientAuth. Only
// ECDSA P-256 keys are accepted (D32).
func (a *Authority) IssueDevice(pub any, deviceID string) (*x509.Certificate, error) {
	k, ok := pub.(*ecdsa.PublicKey)
	if !ok || k.Curve != elliptic.P256() {
		return nil, errors.New("ca: device keys must be ECDSA P-256 (D32)")
	}
	if !ids.ValidUUIDv7(deviceID) {
		return nil, errors.New("ca: bad device ID")
	}
	u, _ := url.Parse(DeviceURIPrefix + deviceID)
	now := time.Now()
	tpl := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "mmp-device " + deviceID},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.AddDate(0, 0, DeviceCertDays), URIs: []*url.URL{u},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	return a.issue(tpl, k)
}

func (a *Authority) issue(tpl *x509.Certificate, pub *ecdsa.PublicKey) (*x509.Certificate, error) {
	der, err := x509.CreateCertificate(rand.Reader, tpl, a.Cert, pub, a.Key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// DeviceID returns the device ID of a client certificate: exactly one SAN URI urn:mmp:device:<uuidv7> and EKU
// client authentication, else an error.
func DeviceID(c *x509.Certificate) (string, error) {
	var id string
	n := 0
	for _, u := range c.URIs {
		if s := u.String(); strings.HasPrefix(s, DeviceURIPrefix) {
			id, n = strings.TrimPrefix(s, DeviceURIPrefix), n+1
		}
	}
	if n != 1 || !ids.ValidUUIDv7(id) {
		return "", errors.New("ca: certificate has no single urn:mmp:device SAN URI")
	}
	for _, e := range c.ExtKeyUsage {
		if e == x509.ExtKeyUsageClientAuth {
			return id, nil
		}
	}
	return "", errors.New("ca: certificate lacks EKU clientAuth")
}

// ---- PEM files

func WriteCert(path string, c *x509.Certificate) error {
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}), 0o644)
}

func WriteKey(path string, k *ecdsa.PrivateKey) error {
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return err
	}
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600)
}

func ReadCert(path string) (*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("ca: %s: no certificate", path)
	}
	return x509.ParseCertificate(blk.Bytes)
}

func ReadKey(path string) (*ecdsa.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("ca: %s: no key", path)
	}
	return x509.ParseECPrivateKey(blk.Bytes)
}

// LoadAuthorityCredential reads <dir>/<name>.crt and the key from a systemd credential (N218): the PEM of the key
// file, sealed with mmp-admin keys seal. Without a credential it is LoadAuthority.
func LoadAuthorityCredential(dir, name, credential string) (*Authority, error) {
	if credential == "" {
		return LoadAuthority(dir, name)
	}
	c, err := ReadCert(filepath.Join(dir, name+".crt"))
	if err != nil {
		return nil, err
	}
	b, err := secrets.Read(credential)
	if err != nil {
		return nil, err
	}
	defer secrets.Clear(b)
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("ca: credential %s: no key", credential)
	}
	defer secrets.Clear(blk.Bytes)
	k, err := x509.ParseECPrivateKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("ca: credential %s: %w", credential, err)
	}
	if !k.PublicKey.Equal(c.PublicKey) {
		return nil, fmt.Errorf("ca: credential %s doesn't hold the key of %s.crt", credential, name)
	}
	return &Authority{c, k}, nil
}

// LoadAuthority reads <dir>/<name>.crt and <dir>/<name>.key.
func LoadAuthority(dir, name string) (*Authority, error) {
	c, err := ReadCert(filepath.Join(dir, name+".crt"))
	if err != nil {
		return nil, err
	}
	k, err := ReadKey(filepath.Join(dir, name+".key"))
	if err != nil {
		return nil, err
	}
	return &Authority{c, k}, nil
}

// InitPKI writes, into dir: tls-ca.crt/.key (server TLS CA), server.crt/.key (for names) and device-ca.crt/.key.
// It refuses to overwrite an existing key.
func InitPKI(dir string, names []string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for _, f := range []string{"tls-ca.key", "device-ca.key", "server.key"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
			return fmt.Errorf("ca: %s exists; refusing to overwrite", f)
		}
	}
	tlsCA, err := NewAuthority("MMP server TLS CA")
	if err != nil {
		return err
	}
	devCA, err := NewAuthority("MMP device CA")
	if err != nil {
		return err
	}
	sk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	sc, err := tlsCA.IssueServer(&sk.PublicKey, names)
	if err != nil {
		return err
	}
	for _, w := range []error{
		WriteCert(filepath.Join(dir, "tls-ca.crt"), tlsCA.Cert), WriteKey(filepath.Join(dir, "tls-ca.key"), tlsCA.Key),
		WriteCert(filepath.Join(dir, "device-ca.crt"), devCA.Cert), WriteKey(filepath.Join(dir, "device-ca.key"), devCA.Key),
		WriteCert(filepath.Join(dir, "server.crt"), sc), WriteKey(filepath.Join(dir, "server.key"), sk),
	} {
		if w != nil {
			return w
		}
	}
	return nil
}
