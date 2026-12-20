package driver

import (
	"errors"
	"golang.org/x/sys/windows"
	"path/filepath"
	"unsafe"
	"zakopw/internal/layout"
)

// Only the elevated service can stage the pinned, signed package. The DLL
// uses the same ownership checks and rollback as the standalone MSI.
func SessionPackage(product string, install bool) error {
	if !layout.Portable || !layout.ControllerAllowed() {
		return Unverified
	}
	if _, err := windows.GUIDFromString(product); err != nil {
		return Unverified
	}
	path := filepath.Join(layout.Root(), "zakop-folder.dll")
	dll, err := windows.LoadDLL(path)
	if err != nil {
		return Unverified
	}
	defer dll.Release()
	fn, err := dll.FindProc("PortableDriver")
	if err != nil {
		return Unverified
	}
	id, _ := windows.UTF16PtrFromString(product)
	var op uintptr
	if install {
		op = 1
	}
	ok, _, _ := fn.Call(uintptr(unsafe.Pointer(id)), op)
	if ok == 0 {
		if install && !errors.Is(Check(), Missing) {
			return Mismatch
		}
		return Unverified
	}
	return nil
}
