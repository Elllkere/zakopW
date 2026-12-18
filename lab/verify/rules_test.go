package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLiveRules(t *testing.T) {
	requireRecordedEvidence(t)
	for _, test := range []string{"live-rules", "single-edits", "native-live-rules"} {
		dir := filepath.Join("..", "..", "docs", "evidence", "2026-12-17-"+test)
		data, e := os.ReadFile(filepath.Join(dir, "serial.log"))
		if e != nil {
			t.Fatal(e)
		}
		log := string(data)
		if test == "native-live-rules" && !strings.Contains(log, "CONFLICT refused, foreign NRPT preserved") {
			t.Fatal("foreign rule not verified")
		}
		if test != "live-rules" && !strings.Contains(log, " domains UPDATED ") {
			t.Fatal("missing independent edits")
		}
		obs, e := readPCAP(filepath.Join(dir, "ethernet.pcap"))
		if e != nil {
			t.Fatal(e)
		}
		if e = compareRules(log, obs); e != nil {
			t.Fatal(e)
		}
		for _, marker := range []string{"LIVE empty", "REJECT missing", "LOOKUP restored voice", "FLOW changed direct", "BLOCK Tcp", "PASS LIVE"} {
			if compareRules(strings.Replace(log, marker, "altered", 1), obs) == nil {
				t.Fatalf("accepted corrupted %s", marker)
			}
		}
		if compareRules(strings.Replace(log, "LIVE changed ", "LIVE changed 0", 1), obs) == nil {
			t.Fatal("accepted restarted component")
		}
		obs[0].target = "unexpected"
		if compareRules(log, obs) == nil {
			t.Fatal("accepted mismatched proxy destination")
		}
	}
}
