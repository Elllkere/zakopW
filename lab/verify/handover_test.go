package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHandoverEvidence(t *testing.T) {
	requireRecordedEvidence(t)
	dir := filepath.Join("..", "..", "docs", "evidence", "2026-12-17-handover")
	data, err := os.ReadFile(filepath.Join(dir, "serial.log"))
	if err != nil {
		t.Fatal(err)
	}
	log := string(data)
	wire, err := readPCAP(filepath.Join(dir, "ethernet.pcap"))
	if err != nil {
		t.Fatal(err)
	}
	if err = compareHandover(log, wire); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ name, from, to string }{
		{"delayed withdrawal", "LOSS v6 ms=49", "LOSS v6 ms=9000"},
		{"missing gateway accepted", "REFUSED missing-v6", "STARTED missing-v6"},
		{"unexpected failure", "network changed: no preferred direct route for ::/0", "network error"},
		{"first UDP lost", "error=<nil>", "error=timeout"},
		{"missing TUN record", "inbound/tun[capture]: inbound packet connection from", "omitted"},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := strings.Replace(log, test.from, test.to, 1)
			if log == changed || compareHandover(changed, wire) == nil {
				t.Fatal("corrupted evidence accepted or mutation missing")
			}
		})
	}
	for i, c := range handoverCases() {
		if c.phase != "switch" {
			continue
		}
		orig := wire[i]
		wire[i].link = 0x77
		if compareHandover(log, wire) == nil {
			t.Fatal("wrong Ethernet MAC accepted")
		}
		wire[i] = orig
		wire[i].local = netip.AddrPortFrom(netip.MustParseAddr("10.77.0.10"), orig.local.Port())
		if compareHandover(log, wire) == nil {
			t.Fatal("stale gateway accepted")
		}
		return
	}
	t.Fatal("no switch case")
}
