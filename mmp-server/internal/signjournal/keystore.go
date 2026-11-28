// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package signjournal

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/zalando/go-keyring"

	"mmp/common/revocation"
)

// Service is the key store service name.
const Service = "mmp-sign"

// Keystore keeps the second copy of the journal head (HLD R186).
type Keystore interface {
	// Get returns the stored head, or nil when there is none.
	Get(account string) (*revocation.KeystoreHead, error)
	Set(account string, h revocation.KeystoreHead) error
	Name() string
}

// OS is the operating system's key store through github.com/zalando/go-keyring: Windows Credential Manager (a
// generic credential "mmp-sign:journal/<installation>"), the Secret Service over D-Bus on Linux (GNOME Keyring,
// KWallet), the macOS Keychain.
type OS struct{}

func (OS) Name() string { return "OS key store" }

func (OS) Get(account string) (*revocation.KeystoreHead, error) {
	s, err := keyring.Get(Service, account)
	if errors.Is(err, keyring.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var h revocation.KeystoreHead
	if err := json.Unmarshal([]byte(s), &h); err != nil {
		return nil, fmt.Errorf("stored journal head: %w", err)
	}
	return &h, nil
}

func (OS) Set(account string, h revocation.KeystoreHead) error {
	b, _ := json.Marshal(h)
	return keyring.Set(Service, account, string(b))
}

// File is the LAB FALLBACK: the head copy in a plain file. It only helps when the file lives somewhere other than the
// journal (a different disk or profile); next to the journal it is lost or rolled back together with it. Use it only
// where no OS key store is available (a headless lab VM without a Secret Service).
type File struct{ Path string }

func (f File) Name() string { return "LAB FALLBACK file " + f.Path }

func (f File) load() (map[string]revocation.KeystoreHead, error) {
	m := map[string]revocation.KeystoreHead{}
	b, err := os.ReadFile(f.Path)
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	return m, json.Unmarshal(b, &m)
}

func (f File) Get(account string) (*revocation.KeystoreHead, error) {
	m, err := f.load()
	if err != nil {
		return nil, err
	}
	if h, ok := m[account]; ok {
		return &h, nil
	}
	return nil, nil
}

func (f File) Set(account string, h revocation.KeystoreHead) error {
	m, err := f.load()
	if err != nil {
		return err
	}
	m[account] = h
	b, _ := json.MarshalIndent(m, "", "  ")
	return writeSync(f.Path, b, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
}
