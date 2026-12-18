package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"zakopw/internal/policy"
)

func TestDiscoverSelf(t *testing.T) {
	path, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	p, e := policy.Compile(policy.Config{Mode: "selective", Resolver: netip.MustParseAddr("10.0.2.3"), Server: netip.MustParseAddrPort("203.0.113.2:443"), Rules: []policy.Rule{{Action: "proxy", Processes: []string{filepath.Base(path)}}}})
	if e != nil {
		t.Fatal(e)
	}
	p, e = discoverApps(p)
	if e != nil || len(p.Apps()) != 1 || !strings.EqualFold(p.Apps()[0], path) {
		t.Fatal(e, len(p.Apps()))
	}
	p, e = discoverApps(p)
	if e != nil || len(p.Apps()) != 1 {
		t.Fatal("duplicate path", e)
	}
}
func TestCacheBeforeLaunchAndMove(t *testing.T) {
	dir := t.TempDir()
	cache := filepath.Join(dir, "cache.json")
	file := filepath.Join(dir, "App.exe")
	if e := os.WriteFile(file, []byte("fixture"), 0600); e != nil {
		t.Fatal(e)
	}
	p, e := policy.Compile(policy.Config{Mode: "selective", Resolver: netip.MustParseAddr("10.0.2.3"), Server: netip.MustParseAddrPort("203.0.113.2:443"), Rules: []policy.Rule{{Action: "block", Processes: []string{"app.exe"}}}})
	if e != nil {
		t.Fatal(e)
	}
	lookup := func(string) []string { return []string{file, file, cache} }
	first := preloadApps(p, cache, lookup)
	if len(first.Processes) != 1 || first.Processes[0] != file {
		t.Fatal(first.Processes)
	}
	rememberApps(first, cache)
	again := preloadApps(p, cache, func(string) []string { return nil })
	if len(again.Processes) != 1 || again.Processes[0] != file {
		t.Fatal(again.Processes)
	}
	old := file
	folder := filepath.Join(dir, "updated")
	if e = os.Mkdir(folder, 0700); e != nil {
		t.Fatal(e)
	}
	file = filepath.Join(folder, "app.exe")
	if e = os.Rename(old, file); e != nil {
		t.Fatal(e)
	}
	updated := preloadApps(again, cache, lookup)
	if len(updated.Processes) != 1 || updated.Processes[0] != file {
		t.Fatal(updated.Processes)
	}
}
