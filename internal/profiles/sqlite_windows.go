package profiles

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Only the small local catalog is persisted. Keep the system SQLite interface
// private, with fixed SQL, bound values and a single explicit write transaction.
var (
	sql      = windows.NewLazySystemDLL("winsqlite3.dll")
	openDB   = sql.NewProc("sqlite3_open_v2")
	closeDB  = sql.NewProc("sqlite3_close")
	prepare  = sql.NewProc("sqlite3_prepare_v2")
	bind     = sql.NewProc("sqlite3_bind_blob")
	step     = sql.NewProc("sqlite3_step")
	colBytes = sql.NewProc("sqlite3_column_bytes")
	colData  = sql.NewProc("sqlite3_column_blob")
	finalize = sql.NewProc("sqlite3_finalize")
	busy     = sql.NewProc("sqlite3_busy_timeout")
)

type db uintptr

func sqlErr(rc uintptr) error { return fmt.Errorf("profile database error %d", rc) }
func open(path string, write bool) (db, error) {
	for _, p := range []*windows.LazyProc{openDB, closeDB, prepare, bind, step, colBytes, colData, finalize, busy} {
		if err := p.Find(); err != nil {
			return 0, err
		}
	}
	name, e := windows.BytePtrFromString(path)
	if e != nil {
		return 0, e
	}
	var handle db
	flags := uintptr(1) // SQLITE_OPEN_READONLY
	if write {
		flags = 2 | 4
	}
	rc, _, _ := openDB.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&handle)), flags, 0)
	if rc != 0 {
		if handle != 0 {
			handle.close()
		}
		return 0, sqlErr(rc)
	}
	busy.Call(uintptr(handle), 2000)
	return handle, nil
}
func (d db) close() { closeDB.Call(uintptr(d)) }
func (d db) exec(query string, row func([]byte, []byte) error, args ...[]byte) error {
	q, err := windows.BytePtrFromString(query)
	if err != nil {
		return err
	}
	var st uintptr
	rc, _, _ := prepare.Call(uintptr(d), uintptr(unsafe.Pointer(q)), uintptr(len(query)), uintptr(unsafe.Pointer(&st)), 0)
	if rc != 0 {
		return sqlErr(rc)
	}
	defer finalize.Call(st)
	for i, b := range args {
		if len(b) == 0 {
			return errors.New("empty catalog value")
		}
		// SQLITE_TRANSIENT makes SQLite copy before the Go buffer is released.
		rc, _, _ = bind.Call(st, uintptr(i+1), uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), ^uintptr(0))
		if rc != 0 {
			return sqlErr(rc)
		}
	}
	for {
		rc, _, _ = step.Call(st)
		if rc == 101 {
			return nil
		}
		if rc != 100 || row == nil {
			return sqlErr(rc)
		}
		var pair [2][]byte
		for i := range pair {
			p, _, _ := colData.Call(st, uintptr(i))
			n, _, _ := colBytes.Call(st, uintptr(i))
			if p == 0 || n == 0 || n > 16<<20 {
				return errors.New("invalid database row")
			}
			// Column storage is owned by SQLite until the next step or finalize.
			pair[i] = unsafe.Slice(*(**byte)(unsafe.Pointer(&p)), int(n))
		}
		if err = row(pair[0], pair[1]); err != nil {
			return err
		}
	}
}

// User-scoped DPAPI. The row name is also bound to the encrypted contents.
func protect(name, data []byte, encrypt bool) ([]byte, error) {
	if len(data) == 0 || len(name) == 0 {
		return nil, errors.New("empty profile data")
	}
	in := windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
	entropy := windows.DataBlob{Size: uint32(len(name)), Data: &name[0]}
	var out windows.DataBlob
	var err error
	if encrypt {
		err = windows.CryptProtectData(&in, nil, &entropy, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	} else {
		err = windows.CryptUnprotectData(&in, nil, &entropy, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	}
	if err != nil {
		return nil, fmt.Errorf("profile protection failed: %w", err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	buf := unsafe.Slice(out.Data, int(out.Size))
	defer clear(buf)
	return append([]byte(nil), buf...), nil
}

// Bind DNS endpoints to the current Windows user with entropy distinct from catalog keys.
func ProtectDNS(data []byte, encrypt bool) ([]byte, error) {
	return protect([]byte("zakopW/dns/v1"), data, encrypt)
}
