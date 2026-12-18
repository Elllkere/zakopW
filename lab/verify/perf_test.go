package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPerformancePaths(t *testing.T) {
	requireRecordedEvidence(t)
	native := filepath.Join("..", "..", "docs", "evidence", "2026-12-17-native-perf")
	if err := perfReport(native, ""); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(native, "serial.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, block := range []string{"s1", "s2", "p1", "p2"} {
		if strings.Count(string(data), " MEMORY "+block+" zakopw ") != 2 || strings.Contains(string(data), " MEMORY "+block+" powershell ") {
			t.Fatalf("missing native DNS guard in %s", block)
		}
	}
	dir := filepath.Join("..", "..", "docs", "evidence", "2026-12-17-performance")
	if err := perfReport(dir, "", dir+"-repeat"); err != nil {
		t.Fatal(err)
	}
	// An otherwise valid report must be rejected when one unmatched
	// application appeared in the core or the peer saw a different path.
	tmp := t.TempDir()
	for _, file := range []string{"serial.log", "traffic.log", "outbound.pcap"} {
		data, e := os.ReadFile(filepath.Join(dir, file))
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(tmp, file), data, 0600); e != nil {
			t.Fatal(e)
		}
	}
	for _, test := range []struct{ file, was, now string }{
		{"serial.log", " INBOUNDS s1 0", " INBOUNDS s1 1"},
		{"traffic.log", "HTTPS s10-4-00 plain", "HTTPS s10-4-00 socks"},
		{"serial.log", "PASS PERF", "incomplete"},
	} {
		path := filepath.Join(tmp, test.file)
		data, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(path, []byte(strings.Replace(string(data), test.was, test.now, 1)), 0600); e != nil {
			t.Fatal(e)
		}
		if e = perfReport(tmp, ""); e == nil {
			t.Fatalf("accepted modified %s", test.was)
		}
		if e = os.WriteFile(path, data, 0600); e != nil {
			t.Fatal(e)
		}
	}
}
func TestPerfStatistics(t *testing.T) {
	if (distribution{3, 5, 4, 8}).q(0.5) != 4.5 {
		t.Fatal("median")
	}
	var s stats
	s.add(perfResult{RTT: []int64{1000, 2000, -1, 9000, 6000}})
	if s.pairs != 2 || s.variation != 4 || s.lost != 1 || s.probes != 5 {
		t.Fatal(s)
	}
}
