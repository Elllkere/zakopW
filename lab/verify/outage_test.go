package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOutageTrace(t *testing.T) {
	requireRecordedEvidence(t)
	dir := filepath.Join("..", "..", "docs", "evidence", "2026-12-17-outage")
	if err := verifyOutage(dir); err != nil {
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
	for _, test := range []struct{ name, from, to string }{
		{"gateway never went down", "GATEWAY early 10.77.0.2 silent", "GATEWAY early 10.77.0.2 pong"},
		{"lost routes", "tun=6 pid=", "tun=5 pid="},
		{"controller restarted", "pid=", "pid=1"},
		{"udp failed", "RESUMED s6u", "LOST s6u"},
		{"missing TCP replacement", "REDIALED s4t", "IGNORED s4t"},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := strings.Replace(string(data), test.from, test.to, 1)
			if changed == string(data) || compareOutage(changed, obs) == nil {
				t.Fatal("altered trace accepted or mutation missing")
			}
		})
	}
	for i, o := range obs {
		if strings.HasPrefix(o.token, "zws4ur") {
			obs[i].local = obs[0].local
			if compareOutage(string(data), obs) == nil {
				t.Fatal("changed relay socket accepted")
			}
			return
		}
	}
	t.Fatal("no UDP recovery")
}
