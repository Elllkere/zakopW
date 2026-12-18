package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHybridRecheck(t *testing.T) {
	requireRecordedEvidence(t)
	if err := verifyHybrid(filepath.Join("..", "..", "docs", "evidence", "2026-12-17-hybrid-recheck")); err != nil {
		t.Fatal(err)
	}
}

func TestHybridEvidence(t *testing.T) {
	requireRecordedEvidence(t)
	dir := filepath.Join("..", "..", "docs", "evidence", "2026-12-17-hybrid")
	data, err := os.ReadFile(filepath.Join(dir, "serial.log"))
	if err != nil {
		t.Fatal(err)
	}
	wire, err := readPCAP(filepath.Join(dir, "ethernet.pcap"))
	if err != nil {
		t.Fatal(err)
	}
	log := string(data)
	if err := compareHybrid(log, wire); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ name, from, to string }{
		{"wrong executable", "FLOW active direct", "FLOW active selected"},
		{"missing guard", "guard retained", "guard missing"},
		{"stale default", "managed=0 prefixes=", "managed=0 prefixes=::/0"},
		{"failed echo", "error=<nil>", "error=timeout"},
		{"duplicate capture", "PASS HYBRID", "PASS HYBRID\n00:00 core.log inbound/tun[capture]: inbound packet connection from [fd73:616b:6f70::1]:40000\n00:00 core.log inbound/tun[capture]: inbound packet connection to [fec0:0:0:ffff::1]:53"},
	} {
		t.Run(test.name, func(t *testing.T) {
			altered := strings.Replace(log, test.from, test.to, 1)
			if altered == log || compareHybrid(altered, wire) == nil {
				t.Fatal("invalid trace accepted or mutation missing")
			}
		})
	}
	if compareHybrid(log, wire[1:]) == nil {
		t.Fatal("missing packet accepted")
	}
	for i, o := range wire {
		if o.target == "voice.example.test" {
			wire[i].target = "wrong.example.test"
			if compareHybrid(log, wire) == nil {
				t.Fatal("wrong SOCKS target accepted")
			}
			return
		}
	}
	t.Fatal("no SOCKS domain")
}
