package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFailoverTrace(t *testing.T) {
	requireRecordedEvidence(t)
	dir := filepath.Join("..", "..", "docs", "evidence", "2026-12-17-failover")
	if err := verifyFailover(dir); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "serial.log"))
	if err != nil {
		t.Fatal(err)
	}
	wire, err := readPCAP(filepath.Join(dir, "ethernet.pcap"))
	if err != nil {
		t.Fatal(err)
	}
	log := string(data)
	for _, test := range []struct{ name, from, to string }{
		{"primary changed", "A=20/20", "A=25/20"},
		{"failed backup", "ECHO backup fd78::2 pong", "ECHO backup fd78::2 silent"},
		{"premature return", "hits=3", "hits=1"},
		{"missing decision", "AUTO ::/0 metric=5", "MISSING ::/0 metric=5"},
		{"failed echo", "error=<nil>", "error=timeout"},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := strings.Replace(log, test.from, test.to, 1)
			if log == changed || compareFailover(changed, wire) == nil {
				t.Fatal("corrupt trace accepted or no mutation")
			}
		})
	}
	for i, c := range failoverCases() {
		if c.phase == "switch" || c.phase == "return" {
			wire[i].link ^= 0x0f
			if compareFailover(log, wire) == nil {
				t.Fatalf("incorrect Ethernet interface accepted in %s", c.phase)
			}
			wire[i].link ^= 0x0f
		}
	}
}
