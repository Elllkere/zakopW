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

func TestXrayTunCapture(t *testing.T) {
	lines := []string{
		"00:00 core.log tun.out [Info] proxy/tun: processing from udp:172.31.254.1:41234 to udp:192.0.2.59:3478",
		"00:01 core.log tun.out [Info] proxy/tun: processing from tcp:[fd73:616b:6f70::1]:41235 to tcp:[2001:2::1]:443",
		"00:02 core.log from tcp:172.31.254.1:41236 accepted tcp:example.test:443 [capture >> upstream]",
	}
	got, e := captures(lines)
	if e != nil || len(got) != 2 || got[0].proto != "udp" || got[0].src.Port() != 41234 || got[0].dst != "192.0.2.59:3478" || got[1].proto != "tcp" || got[1].dst != "[2001:2::1]:443" {
		t.Fatal(got, e)
	}
	for _, bad := range []string{"tcp:127.0.0.1:1 to udp:127.0.0.1:2", "tcp:127.0.0.1:1 to", "udp:127.0.0.1:1 to udp:invalid"} {
		if _, e := captures([]string{"00:00 core.log processing from " + bad}); e == nil {
			t.Fatal(bad)
		}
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
		{"lost capture", "[capture]: inbound connection from", "missing: inbound connection from"},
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
