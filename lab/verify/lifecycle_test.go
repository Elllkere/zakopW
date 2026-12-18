package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProfileSelection(t *testing.T) {
	requireRecordedEvidence(t)
	dir := filepath.Join("..", "..", "docs", "evidence", "2026-12-18-profiles")
	if err := verifyProfiles(dir); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "serial.log"))
	if err != nil {
		t.Fatal(err)
	}
	obs, err := readPCAP(filepath.Join(dir, "ethernet.pcap"))
	if err != nil {
		t.Fatal(err)
	}
	count := map[netip.AddrPort]int{}
	first := netip.MustParseAddrPort("10.77.0.2:1080")
	second := netip.MustParseAddrPort("203.0.113.2:1080")
	for i, o := range obs {
		count[o.remote]++
		if o.remote == second {
			obs[i].remote = first
		}
	}
	if count[first] != 18 || count[second] != 54 {
		t.Fatal(count)
	}
	if compareSession(string(data), obs, profilePeer) == nil {
		t.Fatal("accepted traffic on stale proxy")
	}
}

func TestLifecycleReplay(t *testing.T) {
	requireRecordedEvidence(t)
	dir := filepath.Join("..", "..", "docs", "evidence", "2026-12-18-lifecycle")
	if err := verifyLifecycle(dir); err != nil {
		t.Fatal(err)
	}
	b, e := os.ReadFile(filepath.Join(dir, "serial.log"))
	if e != nil {
		t.Fatal(e)
	}
	obs, e := readPCAP(filepath.Join(dir, "ethernet.pcap"))
	if e != nil {
		t.Fatal(e)
	}
	for _, marker := range []string{"ACTIVE reload", "ERROR reload connected", "CLEAN recovered", "CRASH stale rule confirmed", "FLOW stopped selected", "PASS LIFECYCLE"} {
		if compareLifecycle(strings.Replace(string(b), marker, "invalid", 1), obs) == nil {
			t.Fatalf("accepted corrupted %s", marker)
		}
	}
	if compareLifecycle(string(b), obs[1:]) == nil {
		t.Fatal("accepted incomplete Ethernet trace")
	}
}
