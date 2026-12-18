package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Live traces remain local. Exercise them when available without any network.
func TestOnlineReplay(t *testing.T) {
	dir := os.Getenv("ZAKOPW_ONLINE_TRACE")
	if dir == "" {
		t.Skip("set ZAKOPW_ONLINE_TRACE to the absolute VM run directory")
	}
	log, err := os.ReadFile(filepath.Join(dir, "serial.log"))
	if err != nil {
		t.Fatal(err)
	}
	if err = verifyOnline(dir); err != nil {
		t.Fatal(err)
	}
	obs, err := decode(filepath.Join(dir, "ethernet.pcap"), true)
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{"metric=5 primary=false", "WEB stable selected", "WEB return direct", "CHECK ", "driver stop=0", "PASS ONLINE"} {
		altered := strings.Replace(string(log), marker, "corrupted ", 1)
		if compareOnline(altered, obs, true) == nil {
			t.Fatalf("accepted corrupted %q", marker)
		}
	}
	for i, o := range obs {
		if o.target == "" {
			continue
		}
		obs[i].link = 0x77
		if o.link == 0x77 {
			obs[i].link = 0x78
		}
		if compareOnline(string(log), obs, true) == nil {
			t.Fatal("accepted wrong adapter")
		}
		return
	}
	t.Fatal("missing SOCKS traffic")
}
