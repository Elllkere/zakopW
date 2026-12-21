// Package fakeip stores the two local FakeDNS pools of the disposable Xray lab.
package fakeip

import (
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

const maxFile = 4 << 20

var errState = errors.New("invalid or unavailable FakeIP state")

type entry struct {
	Name string
	IP   netip.Addr
	Used int64
}

type snapshot struct {
	Next netip.Addr
	Rows []entry
}

type Store struct {
	mu     sync.Mutex
	lock   windows.Handle
	path   string
	pool   netip.Prefix
	limit  int
	data   snapshot
	byName map[string]int
	byIP   map[netip.Addr]int
}

// Only the controller in the disposable guest enables persistence. Never
// accept a caller-provided file path from an Xray configuration or profile.
func Guest(pool string, limit int) (*Store, error) {
	if os.Getenv("ZAKOPW_LAB_FAKEIP") != "1" {
		return nil, nil
	}
	host, err := os.Hostname()
	if err != nil || !strings.EqualFold(host, "ZAKOPW-LAB") {
		return nil, errState
	}
	if _, err := os.Stat("C:\\Lab\\guest.marker"); err != nil {
		return nil, errState
	}
	return open("C:\\Lab", pool, limit)
}

func open(dir, pool string, limit int) (*Store, error) {
	var file string
	switch {
	case pool == "192.0.2.0/24" && limit == 250:
		file = "fakeip4.bin"
	case pool == "2001:2::/48" && limit == 4096:
		file = "fakeip6.bin"
	default:
		return nil, errState
	}
	s := &Store{path: filepath.Join(dir, file), pool: netip.MustParsePrefix(pool), limit: limit,
		byName: make(map[string]int), byIP: make(map[netip.Addr]int)}
	// Keep the lock independent of the snapshot being replaced. Windows
	// closes it even when the controller terminates the entire job.
	p, err := windows.UTF16PtrFromString(s.path + ".lock")
	if err != nil {
		return nil, errState
	}
	s.lock, err = windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, errState
	}
	if err = s.load(); err != nil {
		s.Close()
		return nil, errState
	}
	return s, nil
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == 0 {
		return nil
	}
	err := windows.CloseHandle(s.lock)
	s.lock = 0
	return err
}

func validName(name string) bool {
	if len(name) == 0 || len(name) > 253 || !utf8.ValidString(name) || strings.ToLower(name) != name {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

func (s *Store) validIP(ip netip.Addr) bool {
	return s.pool.Contains(ip) && ip != s.pool.Addr() && (!ip.Is4() || ip.As4()[3] != 255)
}

func (s *Store) load() error {
	f, err := os.Open(s.path)
	if errors.Is(err, os.ErrNotExist) {
		s.data.Next = s.pool.Addr().Next()
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil || len(b) > maxFile {
		return errState
	}
	plain, err := s.protect(b, false)
	if err != nil {
		return err
	}
	defer clear(plain)
	if json.Unmarshal(plain, &s.data) != nil || len(s.data.Rows) > s.limit || !s.validIP(s.data.Next) {
		return errState
	}
	for i, r := range s.data.Rows {
		_, byName := s.byName[r.Name]
		_, byIP := s.byIP[r.IP]
		if byName || byIP || !validName(r.Name) || !s.validIP(r.IP) || r.Used <= 0 {
			return errState
		}
		s.byName[r.Name], s.byIP[r.IP] = i, i
	}
	return nil
}

func (s *Store) protect(b []byte, encrypt bool) ([]byte, error) {
	if len(b) == 0 || len(b) > maxFile {
		return nil, errState
	}
	key := []byte("zakopW/lab/fakeip/v1/" + s.pool.String())
	in := windows.DataBlob{Data: &b[0], Size: uint32(len(b))}
	entropy := windows.DataBlob{Data: &key[0], Size: uint32(len(key))}
	var out windows.DataBlob
	var err error
	if encrypt {
		err = windows.CryptProtectData(&in, nil, &entropy, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	} else {
		err = windows.CryptUnprotectData(&in, nil, &entropy, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	}
	if err != nil {
		return nil, errState
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	buf := unsafe.Slice(out.Data, int(out.Size))
	defer clear(buf)
	return append([]byte(nil), buf...), nil
}

func (s *Store) save() error {
	plain, err := json.Marshal(s.data)
	if err != nil {
		return err
	}
	defer clear(plain)
	b, err := s.protect(plain, true)
	if err != nil || len(b) > maxFile {
		return errState
	}
	f, err := os.CreateTemp(filepath.Dir(s.path), ".fakeip-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	from, err := windows.UTF16PtrFromString(f.Name())
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(s.path)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(from, to, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}

func (s *Store) next(ip netip.Addr) netip.Addr {
	if n := ip.Next(); s.validIP(n) {
		return n
	}
	return s.pool.Addr().Next()
}

// New pairs must be durable before a DNS answer can leave the core. Hits
// update only the in-memory LRU until the next allocation. Skip occupied
// addresses, including the eviction victim, when advancing the cursor.
func (s *Store) Assign(name string) (netip.Addr, error) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == 0 || !validName(name) {
		return netip.Addr{}, errState
	}
	now := time.Now().UnixNano()
	if i, ok := s.byName[name]; ok {
		s.data.Rows[i].Used = now
		return s.data.Rows[i].IP, nil
	}
	oldNext := s.data.Next
	ip := oldNext
	for {
		if _, taken := s.byIP[ip]; !taken {
			break
		}
		ip = s.next(ip)
	}
	i := len(s.data.Rows)
	var victim entry
	if i == s.limit {
		i = 0
		for j, r := range s.data.Rows {
			if r.Used < s.data.Rows[i].Used {
				i = j
			}
		}
		victim = s.data.Rows[i]
		// Avoid recycling a burst of still-live answers on a small /24.
		if now-victim.Used < int64(time.Minute) {
			return netip.Addr{}, errState
		}
	} else {
		s.data.Rows = append(s.data.Rows, entry{})
	}
	s.data.Rows[i] = entry{Name: name, IP: ip, Used: now}
	s.data.Next = s.next(ip)
	if err := s.save(); err != nil {
		s.data.Next = oldNext
		if victim.Name == "" {
			s.data.Rows = s.data.Rows[:i]
		} else {
			s.data.Rows[i] = victim
		}
		return netip.Addr{}, errState
	}
	if victim.Name != "" {
		delete(s.byName, victim.Name)
		delete(s.byIP, victim.IP)
	}
	s.byName[name], s.byIP[ip] = i, i
	return ip, nil
}

func (s *Store) Reverse(ip netip.Addr) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i, ok := s.byIP[ip]; ok && s.lock != 0 {
		s.data.Rows[i].Used = time.Now().UnixNano()
		return s.data.Rows[i].Name
	}
	return ""
}
