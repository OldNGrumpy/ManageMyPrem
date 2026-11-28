// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build linux && cgo && fido2

package approveclient

// The fido2 backend links libfido2 1.x (Yubico, BSD-2-Clause) through cgo. It is the only cgo in MMP and builds
// only with the tag fido2 (the slice-2b build notes: CGO_ENABLED=1 go build -tags fido2 ./cmd/mmp-approve, libfido2-dev
// at build time, libfido2 1.x at run time). It gives the authenticator the SHA-256 of client data mmp-approve built
// itself (origin "mmp-approve:"), like the Windows backend, and uses only functions libfido2 has had since 1.0:
// authenticator data comes CBOR-wrapped and is unwrapped here; the attestation object of a registration is built
// here from fmt, authData, sig and x5c (packed, fido-u2f, none).

/*
#cgo LDFLAGS: -lfido2
#include <fido.h>
#include <stdlib.h>
#include <string.h>
*/
import "C"

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"unsafe"

	"mmp/common/cborenc"
	"mmp/common/webauthn"
)

func init() {
	C.fido_init(0)
	register("fido2", func(o Options) (Backend, error) { return &fido2Backend{o: o}, nil })
}

type fido2Backend struct{ o Options }

func (f *fido2Backend) Name() string { return "libfido2 (FIDO2 security key)" }

func ferr(op string, r C.int) error {
	return fmt.Errorf("libfido2 %s: %s (%d)", op, C.GoString(C.fido_strerr(r)), int(r))
}

// open opens the configured device, or the first authenticator libfido2 finds.
func (f *fido2Backend) open() (*C.fido_dev_t, error) {
	path := f.o.Device
	if path == "" {
		list := C.fido_dev_info_new(16)
		if list == nil {
			return nil, errors.New("libfido2: out of memory")
		}
		defer C.fido_dev_info_free(&list, 16)
		var n C.size_t
		if r := C.fido_dev_info_manifest(list, 16, &n); r != C.FIDO_OK {
			return nil, ferr("fido_dev_info_manifest", r)
		}
		if n == 0 {
			return nil, errors.New("libfido2: no FIDO2 authenticator found (plug in the key; check the hidraw ACL)")
		}
		path = C.GoString(C.fido_dev_info_path(C.fido_dev_info_ptr(list, 0)))
	}
	dev := C.fido_dev_new()
	if dev == nil {
		return nil, errors.New("libfido2: out of memory")
	}
	cp := C.CString(path)
	defer C.free(unsafe.Pointer(cp))
	if r := C.fido_dev_open(dev, cp); r != C.FIDO_OK {
		C.fido_dev_free(&dev)
		return nil, ferr("fido_dev_open "+path, r)
	}
	return dev, nil
}

func closeDev(dev *C.fido_dev_t) {
	C.fido_dev_close(dev)
	C.fido_dev_free(&dev)
}

// pin reads the PIN unless the authenticator verifies the user itself; with a PIN, uv is left to the PIN protocol.
func (f *fido2Backend) pin() (*C.char, func(), error) {
	if f.o.NoPIN || f.o.PIN == nil {
		return nil, func() {}, nil
	}
	p, err := f.o.PIN("FIDO2 PIN")
	if err != nil {
		return nil, nil, err
	}
	cp := C.CString(string(p))
	return cp, func() {
		C.memset(unsafe.Pointer(cp), 0, C.size_t(len(p)))
		C.free(unsafe.Pointer(cp))
	}, nil
}

func cbytes(p *C.uchar, n C.size_t) []byte {
	if p == nil || n == 0 {
		return nil
	}
	return C.GoBytes(unsafe.Pointer(p), C.int(n))
}

func (f *fido2Backend) Assert(rpID string, cdj []byte, allow [][]byte) (*Assertion, error) {
	dev, err := f.open()
	if err != nil {
		return nil, err
	}
	defer closeDev(dev)
	a := C.fido_assert_new()
	if a == nil {
		return nil, errors.New("libfido2: out of memory")
	}
	defer C.fido_assert_free(&a)
	h := sha256.Sum256(cdj)
	if r := C.fido_assert_set_clientdata_hash(a, (*C.uchar)(unsafe.Pointer(&h[0])), 32); r != C.FIDO_OK {
		return nil, ferr("set_clientdata_hash", r)
	}
	crp := C.CString(rpID)
	defer C.free(unsafe.Pointer(crp))
	if r := C.fido_assert_set_rp(a, crp); r != C.FIDO_OK {
		return nil, ferr("set_rp", r)
	}
	for _, id := range allow {
		if r := C.fido_assert_allow_cred(a, (*C.uchar)(unsafe.Pointer(&id[0])), C.size_t(len(id))); r != C.FIDO_OK {
			return nil, ferr("allow_cred", r)
		}
	}
	C.fido_assert_set_up(a, C.FIDO_OPT_TRUE)
	pin, done, err := f.pin()
	if err != nil {
		return nil, err
	}
	defer done()
	if pin == nil {
		C.fido_assert_set_uv(a, C.FIDO_OPT_TRUE)
	}
	fmt.Println("Touch your security key ...")
	if r := C.fido_dev_get_assert(dev, a, pin); r != C.FIDO_OK {
		return nil, ferr("get_assert", r)
	}
	if C.fido_assert_count(a) < 1 {
		return nil, errors.New("libfido2: no assertion returned")
	}
	ad, err := unwrapBytes(cbytes(C.fido_assert_authdata_ptr(a, 0), C.fido_assert_authdata_len(a, 0)))
	if err != nil {
		return nil, err
	}
	return &Assertion{AuthenticatorData: ad, Signature: cbytes(C.fido_assert_sig_ptr(a, 0), C.fido_assert_sig_len(a, 0)),
		CredentialID: cbytes(C.fido_assert_id_ptr(a, 0), C.fido_assert_id_len(a, 0)),
		UserHandle:   cbytes(C.fido_assert_user_id_ptr(a, 0), C.fido_assert_user_id_len(a, 0))}, nil
}

func (f *fido2Backend) Create(rpID, rpName string, user User, cdj []byte, algs []int, exclude [][]byte) (*Attestation, error) {
	if len(algs) == 0 || len(user.ID) == 0 {
		return nil, errors.New("user ID and algorithms are required")
	}
	dev, err := f.open()
	if err != nil {
		return nil, err
	}
	defer closeDev(dev)
	c := C.fido_cred_new()
	if c == nil {
		return nil, errors.New("libfido2: out of memory")
	}
	defer C.fido_cred_free(&c)
	coseType := map[int]C.int{webauthn.AlgES256: C.COSE_ES256, webauthn.AlgEdDSA: C.COSE_EDDSA, webauthn.AlgRS256: C.COSE_RS256}
	t, ok := coseType[algs[0]]
	if !ok {
		return nil, fmt.Errorf("libfido2: alg %d not supported", algs[0])
	}
	if r := C.fido_cred_set_type(c, t); r != C.FIDO_OK {
		return nil, ferr("set_type", r)
	}
	h := sha256.Sum256(cdj)
	if r := C.fido_cred_set_clientdata_hash(c, (*C.uchar)(unsafe.Pointer(&h[0])), 32); r != C.FIDO_OK {
		return nil, ferr("set_clientdata_hash", r)
	}
	crp, crn := C.CString(rpID), C.CString(rpName)
	defer C.free(unsafe.Pointer(crp))
	defer C.free(unsafe.Pointer(crn))
	if r := C.fido_cred_set_rp(c, crp, crn); r != C.FIDO_OK {
		return nil, ferr("set_rp", r)
	}
	cun, cud := C.CString(user.Name), C.CString(user.DisplayName)
	defer C.free(unsafe.Pointer(cun))
	defer C.free(unsafe.Pointer(cud))
	if r := C.fido_cred_set_user(c, (*C.uchar)(unsafe.Pointer(&user.ID[0])), C.size_t(len(user.ID)), cun, cud, nil); r != C.FIDO_OK {
		return nil, ferr("set_user", r)
	}
	C.fido_cred_set_rk(c, C.FIDO_OPT_FALSE)
	for _, id := range exclude {
		if len(id) > 0 {
			C.fido_cred_exclude(c, (*C.uchar)(unsafe.Pointer(&id[0])), C.size_t(len(id)))
		}
	}
	pin, done, err := f.pin()
	if err != nil {
		return nil, err
	}
	defer done()
	if pin == nil {
		C.fido_cred_set_uv(c, C.FIDO_OPT_TRUE)
	}
	fmt.Println("Touch your security key ...")
	if r := C.fido_dev_make_cred(dev, c, pin); r != C.FIDO_OK {
		return nil, ferr("make_cred", r)
	}
	format := C.GoString(C.fido_cred_fmt(c))
	ad, err := unwrapBytes(cbytes(C.fido_cred_authdata_ptr(c), C.fido_cred_authdata_len(c)))
	if err != nil {
		return nil, err
	}
	sig := cbytes(C.fido_cred_sig_ptr(c), C.fido_cred_sig_len(c))
	x5c := cbytes(C.fido_cred_x5c_ptr(c), C.fido_cred_x5c_len(c))
	ao, err := attestationObject(format, ad, sig, x5c, algs[0])
	if err != nil {
		return nil, err
	}
	return &Attestation{AttestationObject: ao, CredentialID: cbytes(C.fido_cred_id_ptr(c), C.fido_cred_id_len(c))}, nil
}

// attestationObject rebuilds {fmt, attStmt, authData} from libfido2's parts. The packed statement's alg is the
// attestation signature's: the attestation certificate's key type, or the credential's for self attestation.
func attestationObject(format string, authData, sig, x5c []byte, credAlg int) ([]byte, error) {
	var stmt cborenc.Map
	switch format {
	case "none":
		stmt = cborenc.Map{}
	case "packed":
		alg := credAlg
		if len(x5c) > 0 {
			cert, err := x509.ParseCertificate(x5c)
			if err != nil {
				return nil, err
			}
			switch cert.PublicKey.(type) {
			case *ecdsa.PublicKey:
				alg = webauthn.AlgES256
			case ed25519.PublicKey:
				alg = webauthn.AlgEdDSA
			case *rsa.PublicKey:
				alg = webauthn.AlgRS256
			}
			stmt = cborenc.Map{{"alg", alg}, {"sig", sig}, {"x5c", []any{x5c}}}
		} else {
			stmt = cborenc.Map{{"alg", alg}, {"sig", sig}}
		}
	case "fido-u2f":
		stmt = cborenc.Map{{"sig", sig}, {"x5c", []any{x5c}}}
	default:
		return nil, fmt.Errorf("libfido2: attestation format %q can't be rebuilt from libfido2 1.x parts (use none or packed)", format)
	}
	return cborenc.Marshal(cborenc.Map{{"fmt", format}, {"attStmt", stmt}, {"authData", authData}})
}
