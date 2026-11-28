// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package keyfile is mmp-sign's passphrase-protected Ed25519 key file (simple mode; HLD 3.4 key table, LLD Server
// 6.1 "mmp-sign key backends"). The design fixes no format, so this one is ours (the slice-2a build notes, backlog N155):
//
//	{"format": "mmp-sign-key/v1", "alg": "ed25519", "key_id": "ed25519:…", "pub": "<base64url>",
//	 "label": "…", "created_at": <unix>,
//	 "kdf": {"name": "argon2id", "t": 3, "m_kib": 65536, "p": 4, "salt": "<base64url, 16 bytes>"},
//	 "aead": {"name": "xchacha20poly1305", "nonce": "<base64url, 24 bytes>"},
//	 "ciphertext": "<base64url: the 32-byte Ed25519 seed, sealed, with the 16-byte tag>"}
//
// The AEAD key is Argon2id(passphrase, salt, t, m, p) → 32 bytes (RFC 9106, golang.org/x/crypto/argon2). The
// associated data binds every other member: "mmp-sign-key/v1" 0x00 alg 0x00 key_id 0x00 pub 0x00 label 0x00
// created_at 0x00 "argon2id" t m p salt 0x00 nonce. After opening, the seed's public key must equal pub and key_id.
// Nothing about the key is readable without the passphrase except its public half.
package keyfile

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"

	"mmp/common/ids"
	"mmp/common/signer"
)

// Format is the key file format tag.
const Format = "mmp-sign-key/v1"

// MinPassphrase is the shortest passphrase Create accepts, in characters.
const MinPassphrase = 12

var b64 = base64.RawURLEncoding.Strict()

// KDF holds the Argon2id parameters.
type KDF struct {
	Name string `json:"name"`
	T    uint32 `json:"t"`
	MKiB uint32 `json:"m_kib"`
	P    uint8  `json:"p"`
	Salt string `json:"salt"`
}

// AEAD names the cipher and nonce.
type AEAD struct {
	Name  string `json:"name"`
	Nonce string `json:"nonce"`
}

// File is a key file. Everything but Ciphertext is readable without the passphrase.
type File struct {
	Format     string `json:"format"`
	Alg        string `json:"alg"`
	KeyID      string `json:"key_id"`
	Pub        string `json:"pub"`
	Label      string `json:"label"`
	CreatedAt  int64  `json:"created_at"`
	KDF        KDF    `json:"kdf"`
	AEAD       AEAD   `json:"aead"`
	Ciphertext string `json:"ciphertext"`
}

// Params are the Argon2id cost parameters for a new key file.
type Params struct {
	T    uint32
	MKiB uint32
	P    uint8
}

// Default is RFC 9106's second recommended option (t = 3, 64 MiB, 4 lanes).
var Default = Params{T: 3, MKiB: 64 << 10, P: 4}

// Fast is for tests only (8 MiB, one pass), the lowest Open accepts.
var Fast = Params{T: 1, MKiB: 8 << 10, P: 1}

// Limits on what Open accepts, so a crafted file can't demand absurd work.
const (
	minMKiB = 8 << 10
	maxMKiB = 4 << 20
	maxT    = 64
)

var (
	ErrPassphrase     = errors.New("keyfile: wrong passphrase or damaged key file")
	ErrWeakPassphrase = fmt.Errorf("keyfile: passphrase shorter than %d characters", MinPassphrase)
)

func (f *File) aad() []byte {
	s := Format + "\x00" + f.Alg + "\x00" + f.KeyID + "\x00" + f.Pub + "\x00" + f.Label + "\x00" +
		strconv.FormatInt(f.CreatedAt, 10) + "\x00" + f.KDF.Name + " " + strconv.FormatUint(uint64(f.KDF.T), 10) + " " +
		strconv.FormatUint(uint64(f.KDF.MKiB), 10) + " " + strconv.FormatUint(uint64(f.KDF.P), 10) + " " + f.KDF.Salt + "\x00" + f.AEAD.Nonce
	return []byte(s)
}

func derive(pass []byte, salt []byte, k KDF) []byte {
	return argon2.IDKey(pass, salt, k.T, k.MKiB, k.P, chacha20poly1305.KeySize)
}

// Seal builds a key file around an Ed25519 key.
func Seal(priv ed25519.PrivateKey, pass []byte, label string, p Params) (*File, error) {
	if utf8.RuneCount(pass) < MinPassphrase {
		return nil, ErrWeakPassphrase
	}
	pub := priv.Public().(ed25519.PublicKey)
	salt := make([]byte, 16)
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	f := &File{Format: Format, Alg: "ed25519", KeyID: ids.Ed25519KeyID(pub), Pub: b64.EncodeToString(pub), Label: label,
		CreatedAt: time.Now().Unix(), KDF: KDF{Name: "argon2id", T: p.T, MKiB: p.MKiB, P: p.P, Salt: b64.EncodeToString(salt)},
		AEAD: AEAD{Name: "xchacha20poly1305", Nonce: b64.EncodeToString(nonce)}}
	aead, err := chacha20poly1305.NewX(derive(pass, salt, f.KDF))
	if err != nil {
		return nil, err
	}
	f.Ciphertext = b64.EncodeToString(aead.Seal(nil, nonce, priv.Seed(), f.aad()))
	return f, nil
}

// Create generates a new Ed25519 key and writes it to path (mode 0600; an existing file is never overwritten).
func Create(path string, pass []byte, label string, p Params) (*File, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	f, err := Seal(priv, pass, label, p)
	if err != nil {
		return nil, err
	}
	b, _ := json.MarshalIndent(f, "", "  ")
	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	if _, err := out.Write(append(b, '\n')); err != nil {
		out.Close()
		os.Remove(path)
		return nil, err
	}
	if err := out.Close(); err != nil {
		return nil, err
	}
	return f, nil
}

// Read reads and checks a key file's public part (no passphrase needed).
func Read(path string) (*File, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f File
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("keyfile: %w", err)
	}
	if f.Format != Format || f.Alg != "ed25519" || f.KDF.Name != "argon2id" || f.AEAD.Name != "xchacha20poly1305" {
		return nil, fmt.Errorf("keyfile: %s is not an %s file", path, Format)
	}
	if f.KDF.MKiB < minMKiB || f.KDF.MKiB > maxMKiB || f.KDF.T < 1 || f.KDF.T > maxT || f.KDF.P < 1 {
		return nil, errors.New("keyfile: KDF parameters out of range")
	}
	pub, err := b64.DecodeString(f.Pub)
	if err != nil || len(pub) != ed25519.PublicKeySize || ids.Ed25519KeyID(ed25519.PublicKey(pub)) != f.KeyID {
		return nil, errors.New("keyfile: key_id doesn't match pub")
	}
	return &f, nil
}

// Open unlocks the key.
func (f *File) Open(pass []byte) (ed25519.PrivateKey, error) {
	salt, err1 := b64.DecodeString(f.KDF.Salt)
	nonce, err2 := b64.DecodeString(f.AEAD.Nonce)
	ct, err3 := b64.DecodeString(f.Ciphertext)
	if err1 != nil || err2 != nil || err3 != nil || len(salt) < 16 || len(nonce) != chacha20poly1305.NonceSizeX {
		return nil, errors.New("keyfile: damaged key file")
	}
	aead, err := chacha20poly1305.NewX(derive(pass, salt, f.KDF))
	if err != nil {
		return nil, err
	}
	seed, err := aead.Open(nil, nonce, ct, f.aad())
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, ErrPassphrase
	}
	priv := ed25519.NewKeyFromSeed(seed)
	if b64.EncodeToString(priv.Public().(ed25519.PublicKey)) != f.Pub {
		return nil, errors.New("keyfile: the sealed key doesn't match pub")
	}
	return priv, nil
}

// Signer is an unlocked key file.
type Signer struct {
	signer.Signer
	File *File
	Path string
}

// Unlock reads path and opens it with pass.
func Unlock(path string, pass []byte) (*Signer, error) {
	f, err := Read(path)
	if err != nil {
		return nil, err
	}
	priv, err := f.Open(pass)
	if err != nil {
		return nil, err
	}
	return &Signer{Signer: signer.Ed25519(priv), File: f, Path: path}, nil
}

// PublicKey is the key's public half.
func (f *File) PublicKey() crypto.PublicKey {
	pub, _ := b64.DecodeString(f.Pub)
	return ed25519.PublicKey(pub)
}
