// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build windows

// Package winole is the small part of COM automation (IDispatch) the WUA helper needs (LLD Client 8.5): create an
// object by ProgID, get and put properties, call methods, and read the VARIANT types WUA returns. It stands in for
// github.com/go-ole/go-ole, which the PoC used but this build can't fetch; it uses only golang.org/x/sys/windows.
// Callers lock their goroutine to an OS thread and call Init (MTA) first.
package winole

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	ole32                = windows.NewLazySystemDLL("ole32.dll")
	oleaut32             = windows.NewLazySystemDLL("oleaut32.dll")
	procCoInitializeEx   = ole32.NewProc("CoInitializeEx")
	procCoUninitialize   = ole32.NewProc("CoUninitialize")
	procCLSIDFromProgID  = ole32.NewProc("CLSIDFromProgID")
	procCoCreateInstance = ole32.NewProc("CoCreateInstance")
	procSysAllocString   = oleaut32.NewProc("SysAllocString")
	procSysFreeString    = oleaut32.NewProc("SysFreeString")
	procSysStringLen     = oleaut32.NewProc("SysStringLen")
	procVariantClear     = oleaut32.NewProc("VariantClear")
)

const (
	coinitMultithreaded = 0x0
	clsctxServer        = 0x1 | 0x4 | 0x10 // INPROC_SERVER | LOCAL_SERVER | REMOTE_SERVER
	dispatchMethod      = 1
	dispatchPropertyGet = 2
	dispatchPropertyPut = 4
	dispatchPropRef     = 8
	dispidPropertyPut   = -3
	dispEException      = 0x80020009
	localeUser          = 0x400

	VTEmpty    = 0
	VTNull     = 1
	VTI2       = 2
	VTI4       = 3
	VTR4       = 4
	VTR8       = 5
	VTDate     = 7
	VTBSTR     = 8
	VTDispatch = 9
	VTBool     = 11
	VTVariant  = 12
	VTUnknown  = 13
	VTDecimal  = 14
	VTI1       = 16
	VTUI1      = 17
	VTUI2      = 18
	VTUI4      = 19
	VTI8       = 20
	VTUI8      = 21
	VTInt      = 22
	VTUInt     = 23
)

var (
	iidNull     = windows.GUID{}
	iidDispatch = windows.GUID{Data1: 0x00020400, Data4: [8]byte{0xC0, 0, 0, 0, 0, 0, 0, 0x46}}
)

// HResultError is a failed COM call; Code is the HRESULT, from EXCEPINFO.scode when the object raised an exception
// (how WUA reports 0x8024xxxx errors through IDispatch).
type HResultError struct {
	Op   string
	Code uint32
	Desc string
}

func (e *HResultError) Error() string {
	if e.Desc != "" {
		return fmt.Sprintf("%s: 0x%08X %s", e.Op, e.Code, e.Desc)
	}
	return fmt.Sprintf("%s: 0x%08X", e.Op, e.Code)
}

// HResult is the HRESULT of err, or 0 if it isn't a COM error.
func HResult(err error) uint32 {
	var he *HResultError
	if errors.As(err, &he) {
		return he.Code
	}
	return 0
}

// Init initializes COM for this thread in the multithreaded apartment (U10: STA scans can hang).
func Init() error {
	r, _, _ := procCoInitializeEx.Call(0, coinitMultithreaded)
	if r != 0 && r != 1 { // S_OK, S_FALSE (already initialized)
		return &HResultError{Op: "CoInitializeEx", Code: uint32(r)}
	}
	return nil
}

// Uninit undoes Init.
func Uninit() { procCoUninitialize.Call() }

// Dispatch is an IDispatch pointer.
type Dispatch struct{ p uintptr }

// ptr reinterprets an address the system gave us as a pointer (no uintptr arithmetic, so vet is satisfied).
func ptr(a *uintptr) unsafe.Pointer { return *(*unsafe.Pointer)(unsafe.Pointer(a)) }

type vtbl struct {
	QueryInterface, AddRef, Release, GetTypeInfoCount, GetTypeInfo, GetIDsOfNames, Invoke uintptr
}

func (d *Dispatch) vt() *vtbl { return *(**vtbl)(ptr(&d.p)) }

// Release releases the object (nil-safe).
func (d *Dispatch) Release() {
	if d != nil && d.p != 0 {
		syscall.SyscallN(d.vt().Release, d.p)
		d.p = 0
	}
}

// Create instantiates progID and returns its IDispatch.
func Create(progID string) (*Dispatch, error) {
	var clsid windows.GUID
	if r, _, _ := procCLSIDFromProgID.Call(uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(progID))), uintptr(unsafe.Pointer(&clsid))); r != 0 {
		return nil, &HResultError{Op: "CLSIDFromProgID " + progID, Code: uint32(r)}
	}
	var p uintptr
	if r, _, _ := procCoCreateInstance.Call(uintptr(unsafe.Pointer(&clsid)), 0, clsctxServer, uintptr(unsafe.Pointer(&iidDispatch)),
		uintptr(unsafe.Pointer(&p))); r != 0 {
		return nil, &HResultError{Op: "CoCreateInstance " + progID, Code: uint32(r)}
	}
	return &Dispatch{p: p}, nil
}

// variant is a VARIANT on 64-bit Windows (24 bytes).
type variant struct {
	VT         uint16
	r1, r2, r3 uint16
	Val        int64
	Val2       int64
}

type dispParams struct {
	args   uintptr
	named  uintptr
	nArgs  uint32
	nNamed uint32
}

type excepInfo struct {
	wCode             uint16
	wReserved         uint16
	bstrSource        *uint16
	bstrDescription   *uint16
	bstrHelpFile      *uint16
	dwHelpContext     uint32
	pvReserved        uintptr
	pfnDeferredFillIn uintptr
	scode             int32
}

func (d *Dispatch) dispID(name string) (int32, error) {
	n := windows.StringToUTF16Ptr(name)
	var id int32
	r, _, _ := syscall.SyscallN(d.vt().GetIDsOfNames, d.p, uintptr(unsafe.Pointer(&iidNull)), uintptr(unsafe.Pointer(&n)), 1,
		localeUser, uintptr(unsafe.Pointer(&id)))
	runtime.KeepAlive(n)
	if r != 0 {
		return 0, &HResultError{Op: "GetIDsOfNames " + name, Code: uint32(r)}
	}
	return id, nil
}

func toVariant(v any, bstrs *[]uintptr) (variant, error) {
	switch x := v.(type) {
	case nil:
		return variant{VT: VTEmpty}, nil
	case string:
		b, _, _ := procSysAllocString.Call(uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(x))))
		*bstrs = append(*bstrs, b)
		return variant{VT: VTBSTR, Val: int64(b)}, nil
	case int:
		return variant{VT: VTI4, Val: int64(int32(x))}, nil
	case int32:
		return variant{VT: VTI4, Val: int64(x)}, nil
	case bool:
		if x {
			return variant{VT: VTBool, Val: 0xFFFF}, nil
		}
		return variant{VT: VTBool}, nil
	case *Dispatch:
		return variant{VT: VTDispatch, Val: int64(x.p)}, nil
	}
	return variant{}, fmt.Errorf("winole: unsupported argument type %T", v)
}

// invoke calls IDispatch::Invoke.
func (d *Dispatch) invoke(name string, flags uint16, args ...any) (any, error) {
	if d == nil || d.p == 0 {
		return nil, fmt.Errorf("winole: %s on a released object", name)
	}
	id, err := d.dispID(name)
	if err != nil {
		return nil, err
	}
	var bstrs []uintptr
	defer func() {
		for _, b := range bstrs {
			procSysFreeString.Call(b)
		}
	}()
	vs := make([]variant, len(args))
	for i, a := range args { // arguments go in reverse order
		v, err := toVariant(a, &bstrs)
		if err != nil {
			return nil, err
		}
		vs[len(args)-1-i] = v
	}
	var dp dispParams
	if len(vs) > 0 {
		dp.args, dp.nArgs = uintptr(unsafe.Pointer(&vs[0])), uint32(len(vs))
	}
	putID := int32(dispidPropertyPut)
	if flags&(dispatchPropertyPut|dispatchPropRef) != 0 {
		dp.named, dp.nNamed = uintptr(unsafe.Pointer(&putID)), 1
	}
	var res variant
	var ex excepInfo
	r, _, _ := syscall.SyscallN(d.vt().Invoke, d.p, uintptr(id), uintptr(unsafe.Pointer(&iidNull)), localeUser, uintptr(flags),
		uintptr(unsafe.Pointer(&dp)), uintptr(unsafe.Pointer(&res)), uintptr(unsafe.Pointer(&ex)), 0)
	runtime.KeepAlive(vs)
	runtime.KeepAlive(&putID)
	if r != 0 {
		e := &HResultError{Op: name, Code: uint32(r)}
		if uint32(r) == dispEException {
			if ex.scode != 0 {
				e.Code = uint32(ex.scode)
			}
			if ex.bstrDescription != nil {
				e.Desc = windows.UTF16PtrToString(ex.bstrDescription)
			}
		}
		for _, b := range []*uint16{ex.bstrSource, ex.bstrDescription, ex.bstrHelpFile} {
			if b != nil {
				procSysFreeString.Call(uintptr(unsafe.Pointer(b)))
			}
		}
		return nil, e
	}
	return fromVariant(&res), nil
}

// fromVariant converts and clears a result VARIANT. VT_DISPATCH is returned as *Dispatch (the caller releases it),
// integers as int64, VT_DECIMAL as int64 (MaxDownloadSize), VT_DATE as time.Time (UTC).
func fromVariant(v *variant) any {
	var out any
	switch v.VT {
	case VTEmpty, VTNull:
	case VTI1, VTI2, VTI4, VTI8, VTInt:
		switch v.VT {
		case VTI1:
			out = int64(int8(v.Val))
		case VTI2:
			out = int64(int16(v.Val))
		case VTI4, VTInt:
			out = int64(int32(v.Val))
		default:
			out = v.Val
		}
	case VTUI1, VTUI2, VTUI4, VTUI8, VTUInt:
		switch v.VT {
		case VTUI1:
			out = int64(uint8(v.Val))
		case VTUI2:
			out = int64(uint16(v.Val))
		case VTUI4, VTUInt:
			out = int64(uint32(v.Val))
		default:
			out = v.Val
		}
	case VTR4:
		out = float64(math.Float32frombits(uint32(v.Val)))
	case VTR8:
		out = math.Float64frombits(uint64(v.Val))
	case VTBool:
		out = uint16(v.Val) != 0
	case VTBSTR:
		if v.Val != 0 {
			n, _, _ := procSysStringLen.Call(uintptr(v.Val))
			a := uintptr(v.Val)
			out = windows.UTF16ToString(unsafe.Slice((*uint16)(ptr(&a)), n))
		} else {
			out = ""
		}
	case VTDispatch:
		if v.Val != 0 {
			d := &Dispatch{p: uintptr(v.Val)}
			syscall.SyscallN(d.vt().AddRef, d.p) // the VARIANT's reference goes with VariantClear below
			out = d
		}
	case VTDate:
		days := math.Float64frombits(uint64(v.Val))
		base := time.Date(1899, 12, 30, 0, 0, 0, 0, time.UTC)
		out = base.Add(time.Duration(days * 24 * float64(time.Hour)))
	case VTDecimal:
		// DECIMAL overlays the VARIANT: scale in byte 2, sign in byte 3, Hi32 in bytes 4..7, Lo64 in bytes 8..15.
		scale, sign := uint8(v.r1), uint8(v.r1>>8)
		hi := uint32(v.r2) | uint32(v.r3)<<16
		n := new(big.Int).Lsh(big.NewInt(int64(hi)), 64)
		n.Or(n, new(big.Int).SetUint64(uint64(v.Val)))
		for i := uint8(0); i < scale; i++ {
			n.Div(n, big.NewInt(10))
		}
		if sign != 0 {
			n.Neg(n)
		}
		if n.IsInt64() {
			out = n.Int64()
		} else {
			out = int64(math.MaxInt64)
		}
	default:
		out = fmt.Sprintf("(variant type %d)", v.VT)
	}
	procVariantClear.Call(uintptr(unsafe.Pointer(v)))
	return out
}

// Get reads a property (with optional index arguments, e.g. Item(i)).
func (d *Dispatch) Get(name string, args ...any) (any, error) {
	return d.invoke(name, dispatchPropertyGet|dispatchMethod, args...)
}

// Put sets a property.
func (d *Dispatch) Put(name string, v any) error {
	_, err := d.invoke(name, dispatchPropertyPut, v)
	return err
}

// PutRef sets an object property by reference (IUpdateDownloader.Updates and similar).
func (d *Dispatch) PutRef(name string, v *Dispatch) error {
	_, err := d.invoke(name, dispatchPropRef, v)
	return err
}

// Call calls a method.
func (d *Dispatch) Call(name string, args ...any) (any, error) {
	return d.invoke(name, dispatchMethod, args...)
}

// GetDispatch reads an object property; the caller releases it.
func (d *Dispatch) GetDispatch(name string, args ...any) (*Dispatch, error) {
	v, err := d.Get(name, args...)
	if err != nil {
		return nil, err
	}
	o, ok := v.(*Dispatch)
	if !ok {
		return nil, fmt.Errorf("winole: %s is not an object (%T)", name, v)
	}
	return o, nil
}

// CallDispatch calls a method that returns an object; the caller releases it.
func (d *Dispatch) CallDispatch(name string, args ...any) (*Dispatch, error) {
	v, err := d.Call(name, args...)
	if err != nil {
		return nil, err
	}
	o, ok := v.(*Dispatch)
	if !ok {
		return nil, fmt.Errorf("winole: %s returned no object (%T)", name, v)
	}
	return o, nil
}

// String reads a string property ("" on error or non-string).
func (d *Dispatch) String(name string) string {
	v, err := d.Get(name)
	if err != nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

// Int reads an integer property (0 on error).
func (d *Dispatch) Int(name string, args ...any) int64 {
	v, err := d.Get(name, args...)
	if err != nil {
		return 0
	}
	switch x := v.(type) {
	case int64:
		return x
	case float64:
		return int64(x)
	case bool:
		if x {
			return 1
		}
	}
	return 0
}

// Bool reads a boolean property (false on error).
func (d *Dispatch) Bool(name string) bool {
	v, err := d.Get(name)
	if err != nil {
		return false
	}
	b, _ := v.(bool)
	return b
}
