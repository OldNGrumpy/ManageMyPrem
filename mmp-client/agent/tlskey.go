// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package agent

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"

	"mmp/client/internal/cngkey"
	"mmp/common/ipc"
)

// tlsKey is the key of a new identity (enrollment, renewal). On Windows it is a CNG key the executor creates
// (agent_key_create, N173): in the TPM, else the software KSP, never exportable; the agent keeps only its name
// (tls.keyref). Elsewhere, or when the executor can't create one, an ECDSA P-256 key in a 0600 PEM file (tls.key).
type tlsKey struct {
	signer crypto.Signer
	ref    *cngkey.Ref
	pem    []byte
}

// keyCaller is the agent's IPC client (an interface for tests).
type keyCaller interface {
	Call(op string, body any, out any) error
}

// useCNG and openCNG are the platform switch and the CNG open (variables for tests).
var (
	useCNG  = runtime.GOOS == "windows"
	openCNG = func(r *cngkey.Ref) (crypto.Signer, error) { return cngkey.Open(r) }
)

// errNoExecutor is newTLSKey's answer when the executor couldn't be reached to create a CNG key (N358).
var errNoExecutor = errors.New("TLS key: the executor isn't reachable to create a CNG key")

// newTLSKey makes the key of a new identity. On Windows the executor creates a CNG key; a key file is the fallback
// only when the executor answered and couldn't (an error response, or a key the agent can't open). When the
// executor didn't answer at all (a transport error: pipe missing, busy or closing, N358), newTLSKey fails with
// errNoExecutor instead, unless fileOnNoExecutor: a renewal then keeps the current certificate and tries again at
// the next check; an enrollment retries a few times and only then takes a file.
func newTLSKey(c keyCaller, logger *log.Logger) (*tlsKey, error) {
	return newTLSKeyOpt(c, logger, false)
}

func newTLSKeyOpt(c keyCaller, logger *log.Logger, fileOnNoExecutor bool) (*tlsKey, error) {
	if useCNG && c != nil {
		var r ipc.AgentKeyResp
		err := c.Call(ipc.OpAgentKeyCreate, map[string]any{}, &r)
		var op *ErrOp
		if err != nil && !errors.As(err, &op) {
			if !fileOnNoExecutor {
				return nil, fmt.Errorf("%w: %v", errNoExecutor, err)
			}
			logger.Printf("TLS key: the executor isn't reachable (%v) after repeated tries; using a key file (key_storage software)", err)
		} else {
			if err == nil {
				ref := &cngkey.Ref{Provider: r.Provider, Name: r.Name, Storage: r.Storage}
				s, oerr := openCNG(ref)
				if oerr == nil {
					logger.Printf("TLS key: CNG key %s (%s, key_storage %s)", ref.Name, ref.Provider, ref.Storage)
					return &tlsKey{signer: s, ref: ref}, nil
				}
				err = oerr
				c.Call(ipc.OpAgentKeyDelete, ipc.AgentKeyDeleteReq{Name: r.Name}, nil)
			}
			logger.Printf("TLS key: no CNG key (%v); using a key file (key_storage software)", err)
		}
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	kb, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return nil, err
	}
	return &tlsKey{signer: k, pem: pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})}, nil
}

// save writes the key under dir/<base>.key (PEM) or dir/<base>.keyref (CNG name) and removes the other form.
func (k *tlsKey) save(dir, base string) error {
	if k.ref != nil {
		b, _ := json.Marshal(k.ref)
		if err := os.WriteFile(filepath.Join(dir, base+".keyref"), b, 0o600); err != nil {
			return err
		}
		os.Remove(filepath.Join(dir, base+".key"))
		return nil
	}
	if err := os.WriteFile(filepath.Join(dir, base+".key"), k.pem, 0o600); err != nil {
		return err
	}
	os.Remove(filepath.Join(dir, base+".keyref"))
	return nil
}

// discard deletes a CNG key that won't be used (a refused enrollment or renewal).
func (k *tlsKey) discard(c keyCaller) {
	if k.ref != nil && c != nil {
		c.Call(ipc.OpAgentKeyDelete, ipc.AgentKeyDeleteReq{Name: k.ref.Name}, nil)
	}
}

// promoteKey renames <from>.key or <from>.keyref over <to>.*, removing the other form of <to>.
func promoteKey(dir, from, to string) error {
	p := func(n string) string { return filepath.Join(dir, n) }
	if _, err := os.Stat(p(from + ".keyref")); err == nil {
		if err := os.Rename(p(from+".keyref"), p(to+".keyref")); err != nil {
			return err
		}
		os.Remove(p(to + ".key"))
		return nil
	}
	if err := os.Rename(p(from+".key"), p(to+".key")); err != nil {
		return err
	}
	os.Remove(p(to + ".keyref"))
	return nil
}
