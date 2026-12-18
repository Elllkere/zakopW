package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOnlineResponse(t *testing.T) {
	if validResponse("h3", "www.google.com", "HTTP/1.1/200") || validResponse("ws", "gateway.discord.gg", "HTTP/1.1/101") || validResponse("tcp", "discord.com", "HTTP/1.1/200") {
		t.Fatal("protocol fallback or incomplete Discord handshake")
	}
	if !validResponse("h3", "www.google.com", "HTTP/3.0/200/h3") || !validResponse("ws", "gateway.discord.gg", "Hello/op10/41250ms") {
		t.Fatal("expected live handshake")
	}
}
func TestLiveControl(t *testing.T) {
	dir := os.Getenv("ZAKOPW_COMPARE_TRACE")
	if dir == "" {
		t.Skip("set ZAKOPW_COMPARE_TRACE to the absolute path of a completed comparison")
	}
	for _, tc := range []struct{ name, from, to string }{
		{"original", "", ""},
		{"default", "::/0 if=4", "::/0 if=10"},
		{"lost-proxy", "inbound/tun[capture]: inbound connection from", "missing: inbound connection from"},
		{"fallback", "HTTP/3.0/200/h3", "HTTP/1.1/200"},
		{"control", "LIVE control h3", "LIVE active h3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			for _, file := range []string{"serial.log", "traffic.log", "ethernet.pcap"} {
				b, e := os.ReadFile(filepath.Join(dir, file))
				if e != nil {
					t.Fatal(e)
				}
				if file == "serial.log" && tc.name != "original" {
					b = []byte(strings.Replace(string(b), tc.from, tc.to, 1))
				}
				if e = os.WriteFile(filepath.Join(tmp, file), b, 0600); e != nil {
					t.Fatal(e)
				}
			}
			e := verifyLive(tmp)
			if (e == nil) != (tc.name == "original") {
				t.Fatalf("unexpected result: %v", e)
			}
		})
	}
}
