// Package dnsmanager owns the guest's selective Windows name resolution rules.
package dnsmanager

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Minimal synchronous WMI client for the static DNS provider methods.
// All COM calls (including Release) run on the guard's locked OS thread.
var (
	ole          = windows.NewLazySystemDLL("ole32.dll")
	auto         = windows.NewLazySystemDLL("oleaut32.dll")
	create       = ole.NewProc("CoCreateInstance")
	blanket      = ole.NewProc("CoSetProxyBlanket")
	allocString  = auto.NewProc("SysAllocString")
	freeString   = auto.NewProc("SysFreeString")
	clearVariant = auto.NewProc("VariantClear")
	arrayNew     = auto.NewProc("SafeArrayCreateVector")
	arrayPut     = auto.NewProc("SafeArrayPutElement")
	arrayGet     = auto.NewProc("SafeArrayGetElement")
	lower        = auto.NewProc("SafeArrayGetLBound")
	upper        = auto.NewProc("SafeArrayGetUBound")
)

const (
	vtBstr    = 8
	vtBool    = 11
	vtUnknown = 13
	vtArray   = 0x2000
)

type variant struct {
	kind         uint16
	_            [6]byte
	value, extra uintptr
}

func (v *variant) clear() { clearVariant.Call(uintptr(unsafe.Pointer(v))) }
func (v *variant) text() string {
	return windows.UTF16PtrToString(*(**uint16)(unsafe.Pointer(&v.value)))
}
func bstr(s string) (uintptr, error) {
	p, e := windows.UTF16PtrFromString(s)
	if e != nil {
		return 0, e
	}
	b, _, _ := allocString.Call(uintptr(unsafe.Pointer(p)))
	if b == 0 {
		return 0, fmt.Errorf("cannot allocate BSTR")
	}
	return b, nil
}
func hr(where string, r uintptr) error {
	if int32(r) < 0 {
		return fmt.Errorf("%s HRESULT 0x%08x", where, uint32(r))
	}
	return nil
}

// IUnknown prefix shared by IWbemLocator, IWbemServices and IWbemClassObject.
type object struct{ vt *[26]uintptr }

func (o *object) release() { syscall.SyscallN(o.vt[2], uintptr(unsafe.Pointer(o))) }

func connect(namespace string) (*object, error) {
	cls, _ := windows.GUIDFromString("{4590f811-1d3a-11d0-891f-00aa004b2e24}")
	iid, _ := windows.GUIDFromString("{dc12a687-737f-11cf-884d-00aa004b2e24}")
	var loc, svc *object
	r, _, _ := create.Call(uintptr(unsafe.Pointer(&cls)), 0, 1, uintptr(unsafe.Pointer(&iid)), uintptr(unsafe.Pointer(&loc)))
	if err := hr("CoCreateInstance", r); err != nil {
		return nil, err
	}
	defer loc.release()
	ns, err := bstr(namespace)
	if err != nil {
		return nil, err
	}
	defer freeString.Call(ns)
	r, _, _ = syscall.SyscallN(loc.vt[3], uintptr(unsafe.Pointer(loc)), ns, 0, 0, 0, 0, 0, 0, uintptr(unsafe.Pointer(&svc)))
	if err = hr("ConnectServer "+namespace, r); err != nil {
		return nil, err
	}
	// Windows authentication, call-level authentication, impersonation.
	r, _, _ = blanket.Call(uintptr(unsafe.Pointer(svc)), 10, 0, 0, 3, 3, 0, 0)
	if err = hr("CoSetProxyBlanket", r); err != nil {
		svc.release()
		return nil, err
	}
	return svc, nil
}

type stringList string // singleton SAFEARRAY(BSTR) for Namespace and NameServers
func (o *object) put(key string, x any) error {
	var v variant
	defer v.clear()
	switch value := x.(type) {
	case bool:
		v.kind = vtBool
		if value {
			v.value = 0xffff
		}
	case string, stringList:
		b, err := bstr(fmt.Sprint(value))
		if err != nil {
			return err
		}
		if _, list := value.(stringList); list {
			defer freeString.Call(b)
			v.kind = vtArray | vtBstr
			v.value, _, _ = arrayNew.Call(vtBstr, 0, 1)
			if v.value == 0 {
				return fmt.Errorf("cannot allocate SAFEARRAY")
			}
			var index int32
			r, _, _ := arrayPut.Call(v.value, uintptr(unsafe.Pointer(&index)), b)
			if err = hr("SafeArrayPutElement", r); err != nil {
				return err
			}
		} else {
			v.kind = vtBstr
			v.value = b
		}
	default:
		return fmt.Errorf("unsupported parameter %s", key)
	}
	name, err := windows.UTF16PtrFromString(key)
	if err != nil {
		return err
	}
	r, _, _ := syscall.SyscallN(o.vt[5], uintptr(unsafe.Pointer(o)), uintptr(unsafe.Pointer(name)), 0, uintptr(unsafe.Pointer(&v)), 0)
	return hr("Put "+key, r)
}

func (o *object) get(name string) (variant, error) {
	var v variant
	key, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return v, err
	}
	r, _, _ := syscall.SyscallN(o.vt[4], uintptr(unsafe.Pointer(o)), uintptr(unsafe.Pointer(key)), 0, uintptr(unsafe.Pointer(&v)), 0, 0)
	return v, hr("Get "+name, r)
}

func (v *variant) each(kind uint16, fn func(*variant) error) error {
	if v.kind == 0 || v.kind == 1 {
		return nil
	} // VT_EMPTY / VT_NULL
	if v.kind != vtArray|kind || v.value == 0 {
		return fmt.Errorf("unexpected array type 0x%x", v.kind)
	}
	var lo, hi int32
	for proc, ptr := range map[*windows.LazyProc]*int32{lower: &lo, upper: &hi} {
		r, _, _ := proc.Call(v.value, 1, uintptr(unsafe.Pointer(ptr)))
		if err := hr("SafeArray bounds", r); err != nil {
			return err
		}
	}
	for i := lo; i <= hi; i++ {
		item := variant{kind: kind}
		r, _, _ := arrayGet.Call(v.value, uintptr(unsafe.Pointer(&i)), uintptr(unsafe.Pointer(&item.value)))
		if err := hr("SafeArrayGetElement", r); err != nil {
			return err
		}
		err := fn(&item)
		item.clear()
		if err != nil {
			return err
		}
	}
	return nil
}

func (o *object) field(key string) (string, error) {
	v, err := o.get(key)
	if err != nil {
		return "", err
	}
	defer v.clear()
	if v.kind == vtBstr {
		return v.text(), nil
	}
	var result string
	count := 0
	err = v.each(vtBstr, func(item *variant) error { count++; result = item.text(); return nil })
	if count != 1 {
		return "", fmt.Errorf("expected one %s", key)
	}
	return result, err
}

func (s *object) call(class, method string, params map[string]any, visit func(*object) error) error {
	err := s.invoke(class, method, params, visit)
	if err != nil {
		return fmt.Errorf("%s.%s: %w", class, method, err)
	}
	return nil
}
func (s *object) invoke(class, method string, params map[string]any, visit func(*object) error) error {
	c, err := bstr(class)
	if err != nil {
		return err
	}
	defer freeString.Call(c)
	m, err := bstr(method)
	if err != nil {
		return err
	}
	defer freeString.Call(m)
	var def, sig, in, out *object
	// Even an unfiltered NRPT Get takes an instance of the input
	// class with unset optional properties. Clear takes no arguments.
	if method != "Clear" {
		r, _, _ := syscall.SyscallN(s.vt[6], uintptr(unsafe.Pointer(s)), c, 0, 0, uintptr(unsafe.Pointer(&def)), 0)
		if err = hr("GetObject", r); err != nil {
			return err
		}
		defer def.release()
		r, _, _ = syscall.SyscallN(def.vt[19], uintptr(unsafe.Pointer(def)), m, 0, uintptr(unsafe.Pointer(&sig)), 0)
		if err = hr("GetMethod", r); err != nil {
			return err
		}
		if sig == nil {
			return fmt.Errorf("missing input signature")
		}
		defer sig.release()
		r, _, _ = syscall.SyscallN(sig.vt[15], uintptr(unsafe.Pointer(sig)), 0, uintptr(unsafe.Pointer(&in)))
		if err = hr("SpawnInstance", r); err != nil {
			return err
		}
		defer in.release()
		for k, x := range params {
			if err = in.put(k, x); err != nil {
				return err
			}
		}
	}
	r, _, _ := syscall.SyscallN(s.vt[24], uintptr(unsafe.Pointer(s)), c, m, 0, 0, uintptr(unsafe.Pointer(in)), uintptr(unsafe.Pointer(&out)), 0)
	if err = hr("ExecMethod", r); err != nil {
		return err
	}
	if out == nil {
		// The DNS provider can return WBEM_S_NO_ERROR with no output
		// object for an empty query or an operation without PassThru.
		// Every rule mutation is checked by a separate read-back.
		if r == 0 {
			return nil
		}
		return fmt.Errorf("no method result (status 0x%x)", r)
	}
	defer out.release()
	ret, err := out.get("ReturnValue")
	if err != nil {
		return err
	}
	defer ret.clear()
	if ret.kind != 1 && ((ret.kind != 3 && ret.kind != 19) || uint32(ret.value) != 0) {
		return fmt.Errorf("return type %d code %d", ret.kind, uint32(ret.value))
	}
	if visit == nil {
		return nil
	}
	items, err := out.get("CmdletOutput")
	if err != nil {
		return err
	}
	defer items.clear()
	return items.each(vtUnknown, func(item *variant) error {
		unknown := *(**object)(unsafe.Pointer(&item.value))
		if unknown == nil {
			return fmt.Errorf("empty embedded object")
		}
		iid, _ := windows.GUIDFromString("{dc12a681-737f-11cf-884d-00aa004b2e24}")
		var obj *object
		r, _, _ := syscall.SyscallN(unknown.vt[0], item.value, uintptr(unsafe.Pointer(&iid)), uintptr(unsafe.Pointer(&obj)))
		if err := hr("QI IWbemClassObject", r); err != nil {
			return err
		}
		defer obj.release()
		return visit(obj)
	})
}

func withProvider(fn func(provider) error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.CoInitializeEx(0, windows.COINIT_MULTITHREADED); err != nil {
		return err
	}
	defer windows.CoUninitialize()
	rules, err := connect("ROOT\\Microsoft\\Windows\\DNS")
	if err != nil {
		return err
	}
	defer rules.release()
	cache, err := connect("ROOT\\StandardCimv2")
	if err != nil {
		return err
	}
	defer cache.release()
	return fn(provider{rules, cache})
}
