package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func requireRecordedEvidence(t *testing.T) {
	t.Helper()
	if _, err := os.Stat(filepath.Join("..", "..", "docs", "evidence")); os.IsNotExist(err) {
		t.Skip("local VM recordings unavailable in source distribution")
	}
}

func TestWindowsTrace(t *testing.T) {
	requireRecordedEvidence(t)
	dir := filepath.Join("..", "..", "docs", "evidence", "2026-12-17")
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	log, wire := read("serial.log"), read("ethernet.pcap")
	for _, tc := range []struct{ name, from, to string }{
		{"original", "", ""},
		{"wrong default", "::/0 if=4", "::/0 if=10"},
		{"lost capture", "inbound/tun[capture]: inbound connection from", "missing: inbound connection from"},
		{"reopened control", "existing-tcp 10.77.0.10:50923", "existing-tcp 10.77.0.10:51023"},
		{"wrong application address", "plain.example.test tcp 172.31.254.1", "plain.example.test tcp 172.31.254.2"},
		{"truncated pcap", "", ""},
		{"wrong SOCKS target", "voice.example.test", "other.example.test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			s, w := log, wire
			switch tc.name {
			case "original":
			case "truncated pcap":
				w = wire[:len(wire)-1]
			case "wrong SOCKS target":
				w = bytes.ReplaceAll(wire, []byte(tc.from), []byte(tc.to))
			default:
				s = bytes.Replace(log, []byte(tc.from), []byte(tc.to), 1)
			}
			for path, b := range map[string][]byte{"serial.log": s, "ethernet.pcap": w} {
				if err := os.WriteFile(filepath.Join(tmp, path), b, 0600); err != nil {
					t.Fatal(err)
				}
			}
			err := verify(tmp)
			if (err == nil) != (tc.name == "original") {
				t.Fatalf("unexpected verification outcome: %v", err)
			}
		})
	}
}
