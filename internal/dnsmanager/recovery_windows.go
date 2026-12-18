package dnsmanager

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

const journalPath = `C:\Lab\zakopw-nrpt.json`
const ownerPrefix = "ZakopW-Lab-"

type record struct {
	Owner string
	IDs   map[string]string
}

// One guard or recovery reader per machine. The kernel releases this
// non-inheritable handle even when the process tree is forcibly terminated.
func exclusive() (func(), error) {
	name, err := windows.UTF16PtrFromString("Global\\ZakopW-Lab-NRPT")
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateMutex(nil, false, name)
	if err != nil {
		if h != 0 {
			windows.CloseHandle(h)
		}
		return nil, fmt.Errorf("DNS manager already active or inaccessible: %w", err)
	}
	return func() { windows.CloseHandle(h) }, nil
}

func checkGuest() error {
	host, err := os.Hostname()
	exe, e := os.Executable()
	if err != nil || e != nil || !strings.EqualFold(host, "ZAKOPW-LAB") || !strings.EqualFold(exe, "C:\\Lab\\zakopw.exe") {
		return fmt.Errorf("DNS manager requires the lab guest")
	}
	_, err = os.Stat("C:\\Lab\\guest.marker")
	return err
}

// Write intent before Add and persist the assigned IDs before acknowledging
// a policy. A torn temporary file is never considered a recovery record.
func (l *lease) save() error {
	if l.path == "" {
		return nil
	}
	f, err := os.CreateTemp(filepath.Dir(l.path), "nrpt-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(record{l.owner, l.ids})
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), l.path)
}
func readRecord(path string) (record, error) {
	var r record
	data, err := os.ReadFile(path)
	if err != nil {
		return r, err
	}
	if len(data) > 65536 || json.Unmarshal(data, &r) != nil || !strings.HasPrefix(r.Owner, ownerPrefix) || r.IDs == nil || len(r.IDs) > 128 {
		return r, fmt.Errorf("invalid DNS journal")
	}
	if _, err = windows.GUIDFromString(strings.TrimPrefix(r.Owner, ownerPrefix)); err != nil {
		return r, fmt.Errorf("invalid DNS owner")
	}
	for name, id := range r.IDs {
		if len(name) > 254 || (!validName.MatchString(name) && name != ".") || len(id) > 128 {
			return r, fmt.Errorf("invalid DNS record")
		}
	}
	return r, nil
}
func recoverRecord(db backend, path string, r record) error {
	l := lease{db: db, path: path, ids: r.IDs, owner: r.Owner, dirty: true}
	return l.close()
}

// RecoverGuest runs only before activation or after the controller has
// joined the previous guard. It never adopts a pre-existing DNS policy.
func RecoverGuest() error {
	if err := checkGuest(); err != nil {
		return err
	}
	unlock, err := exclusive()
	if err != nil {
		return err
	}
	defer unlock()
	r, err := readRecord(journalPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return withProvider(func(db provider) error { return recoverRecord(db, journalPath, r) })
}
