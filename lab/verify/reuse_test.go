package main

import (
	"path/filepath"
	"testing"
)

// Preserve the observed bad mapping (run22) to distinguish it from a peer
// timeout. This is historical evidence, not the expected live behaviour.
func TestOldUDPMisroute(t *testing.T) {
	requireRecordedEvidence(t)
	obs, e := readPCAP(filepath.Join("..", "..", "docs", "evidence", "2026-12-17-udp-reuse", "ethernet.pcap"))
	if e != nil {
		t.Fatal(e)
	}
	if len(obs) != 465 {
		t.Fatal(len(obs))
	}
	last := obs[len(obs)-1]
	if last.protocol != "udp" || last.target != "192.0.2.6" || last.frame != 6022 {
		t.Fatal(last)
	}
	for _, o := range obs {
		if o.frame == 1306 && o.local == last.local && o.remote == last.remote && o.target == "203.0.113.21" {
			return
		}
	}
	t.Fatal("missing reused SOCKS association")
}
