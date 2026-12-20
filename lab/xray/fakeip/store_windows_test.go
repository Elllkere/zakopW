package fakeip

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

const v4 = "192.0.2.0/24"
const v6 = "2001:2::/48"

func testPool(t *testing.T, dir, pool string, size int) *Store {
	t.Helper()
	s, err := open(dir, pool, size)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func assign(t *testing.T, s *Store, name string) netip.Addr {
	t.Helper()
	ip, err := s.Assign(name)
	if err != nil || !s.pool.Contains(ip) {
		t.Fatal(ip, err)
	}
	return ip
}

func TestRestart(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		pool string
		size int
	}{{v4, 250}, {v6, 4096}} {
		s := testPool(t, dir, tc.pool, tc.size)
		if other, err := open(dir, tc.pool, tc.size); err == nil {
			other.Close()
			t.Fatal("second writer")
		}
		a := assign(t, s, "First.TEST.")
		b := assign(t, s, "second.test")
		if b == a || assign(t, s, "first.test") != a {
			t.Fatal("alias")
		}
		raw, err := os.ReadFile(s.path)
		if err != nil || len(raw) == 0 || bytes.Contains(raw, []byte("first.test")) {
			t.Fatal("unprotected state")
		}
		if err = s.Close(); err != nil {
			t.Fatal(err)
		}
		s = testPool(t, dir, tc.pool, tc.size)
		if s.Reverse(a) != "first.test" || s.Reverse(b) != "second.test" || assign(t, s, "second.test") != b {
			t.Fatal("lost association")
		}
		if c := assign(t, s, "new.test"); c == a || c == b {
			t.Fatal("reused address")
		}
		if s.Reverse(netip.MustParseAddr("198.18.1.1")) != "" {
			t.Fatal("router pool restored")
		}
		s.Close()
	}
	if _, err := open(dir, "198.18.0.0/15", 250); err == nil {
		t.Fatal("router pool accepted")
	}
}

func TestAbruptExit(t *testing.T) {
	const child = "ZAKOPW_FAKEIP_TEST_CHILD"
	if os.Getenv(child) == "1" {
		s := testPool(t, ".", v4, 250)
		ip := assign(t, s, "abrupt.test")
		// Skip all Close and cleanup callbacks, just as on job termination.
		fmt.Print(ip)
		os.Exit(23)
	}
	dir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestAbruptExit$")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), child+"=1")
	output, err := cmd.Output()
	if err == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 23 {
		t.Fatal("child did not finish assignment", err)
	}
	ip, err := netip.ParseAddr(string(output))
	if err != nil {
		t.Fatal(err)
	}
	s := testPool(t, dir, v4, 250)
	if s.Reverse(ip) != "abrupt.test" || assign(t, s, "abrupt.test") != ip {
		t.Fatal("assignment lost after abrupt exit")
	}
}

func TestBrokenState(t *testing.T) {
	dir := t.TempDir()
	s := testPool(t, dir, v4, 250)
	assign(t, s, "first.test")
	raw, err := os.ReadFile(s.path)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "fakeip6.bin"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = open(dir, v6, 4096); err == nil {
		t.Fatal("swapped pools")
	}
	s.data.Rows = append(s.data.Rows, s.data.Rows[0])
	if err = s.save(); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err = open(dir, v4, 250); err == nil {
		t.Fatal("duplicate records")
	}
	raw[len(raw)/2] ^= 1
	for _, b := range [][]byte{raw, nil, raw[:10], make([]byte, maxFile+1)} {
		if err = os.WriteFile(s.path, b, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err = open(dir, v4, 250); err == nil {
			t.Fatal("damaged pool accepted")
		}
		after, err := os.ReadFile(s.path)
		if err != nil || !bytes.Equal(b, after) {
			t.Fatal("overwrote damaged state")
		}
	}
}

func TestFailedCommit(t *testing.T) {
	dir := t.TempDir()
	s := testPool(t, dir, v4, 250)
	a := assign(t, s, "first.test")
	next := s.data.Next
	s.path = filepath.Join(dir, "missing", "test.bin")
	if ip, err := s.Assign("new.test"); err == nil || ip.IsValid() {
		t.Fatal("returned unsaved address")
	}
	if s.Reverse(next) != "" || s.Reverse(a) != "first.test" || len(s.data.Rows) != 1 || s.data.Next != next {
		t.Fatal("uncommitted data visible")
	}
	s.Close()
	s = testPool(t, dir, v4, 250)
	if s.Reverse(a) != "first.test" || assign(t, s, "new.test") != next {
		t.Fatal("wrong committed snapshot")
	}
}

func TestFullPool(t *testing.T) {
	dir := t.TempDir()
	s := testPool(t, dir, v4, 250)
	start := time.Now()
	seen := map[netip.Addr]bool{}
	for i := range 250 {
		ip := assign(t, s, fmt.Sprintf("name%d.test", i))
		if seen[ip] || ip.As4()[3] == 0 || ip.As4()[3] == 255 {
			t.Fatal("collision", ip)
		}
		seen[ip] = true
	}
	t.Log("250 durable allocations", time.Since(start))
	if _, err := s.Assign("burst.test"); err == nil {
		t.Fatal("recent entry evicted")
	}
	old := s.data.Rows[1].IP
	s.data.Rows[1].Used = time.Now().Add(-time.Hour).UnixNano()
	first := assign(t, s, "name0.test")
	newIP := assign(t, s, "after.test")
	if seen[newIP] || s.Reverse(old) != "" || s.Reverse(first) != "name0.test" {
		t.Fatal("unsafe eviction")
	}
	s.Close()
	s = testPool(t, dir, v4, 250)
	if s.Reverse(old) != "" || s.Reverse(newIP) != "after.test" || s.Reverse(first) != "name0.test" {
		t.Fatal("eviction lost on restart")
	}
}

func TestConcurrentLookup(t *testing.T) {
	s := testPool(t, t.TempDir(), v4, 250)
	var done sync.WaitGroup
	for i := range 64 {
		done.Go(func() {
			name := fmt.Sprintf("name%d.test", i%8)
			ip, err := s.Assign(name)
			if err != nil || s.Reverse(ip) != name {
				t.Error("wrong concurrent lookup")
			}
		})
	}
	done.Wait()
	if len(s.data.Rows) != 8 {
		t.Fatal("duplicate assignment")
	}
}
