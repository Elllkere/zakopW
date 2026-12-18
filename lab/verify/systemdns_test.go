package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSystemDNSReplay(t *testing.T) {
	requireRecordedEvidence(t)
	if err := verifySystemDNS(filepath.Join("..", "..", "docs", "evidence", "2026-12-17-native-system-dns")); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join("..", "..", "docs", "evidence", "2026-12-17-system-dns")
	if e := verifySystemDNS(dir); e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(filepath.Join(dir, "serial.log"))
	if e != nil {
		t.Fatal(e)
	}
	obs, e := readPCAP(filepath.Join(dir, "ethernet.pcap"))
	if e != nil {
		t.Fatal(e)
	}
	for _, marker := range []string{"LOOKUP primary games", "LOOKUP switch mixed", "LOOKUP crash voice", "SESSION return", "NRPT READY 4", "PASS SYSTEMDNS"} {
		if compareSystemDNS(strings.Replace(string(b), marker, "invalid", 1), obs) == nil {
			t.Fatalf("accepted corrupted %s", marker)
		}
	}
	for i, o := range obs {
		if o.target != "voice.example.test" {
			continue
		}
		obs[i].target = "control.example.test"
		if compareSystemDNS(string(b), obs) == nil {
			t.Fatal("accepted incorrect mapped domain")
		}
		return
	}
	t.Fatal("no voice captures")
}
