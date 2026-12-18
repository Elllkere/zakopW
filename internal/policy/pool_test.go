package policy

import (
	"net/netip"
	"testing"
)

func TestWindowsDefaultPool(t *testing.T) {
	cfg := Config{Mode: "selective", Domains: []string{"discord.com"}, Server: netip.MustParseAddrPort("10.77.0.2:1080"), Resolver: netip.MustParseAddr("10.77.0.53")}
	p, e := Compile(cfg)
	if e != nil {
		t.Fatal(e)
	}
	if !p.Routes.Contains(netip.MustParseAddr("192.0.2.2")) || p.Routes.Contains(netip.MustParseAddr("198.18.1.127")) {
		t.Fatal("router pool captured")
	}
	if p.Core()["dns"].(Object)["servers"].([]Object)[1]["inet4_range"] != Fake4 {
		t.Fatal("DNS mismatch")
	}
	if netip.MustParsePrefix(Fake4).Overlaps(netip.MustParsePrefix(RouterFake4)) {
		t.Fatal("default pools overlap")
	}
	cfg.FakeIPv4 = RouterFake4
	old, e := Compile(cfg)
	if e != nil || !old.Routes.Contains(netip.MustParseAddr("198.19.255.254")) || old.Routes.Contains(netip.MustParseAddr("192.0.2.2")) {
		t.Fatal("explicit legacy profile")
	}
	for _, bad := range []string{"0.0.0.0/0", "10.0.0.0/8", "192.0.2.0/23"} {
		cfg.FakeIPv4 = bad
		if _, e = Compile(cfg); e == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	cfg.FakeIPv4 = Fake4
	cfg.Prefixes = []string{"192.0.2.12"}
	if _, e = Compile(cfg); e == nil {
		t.Fatal("overlapping IP rule")
	}
	cfg.Prefixes = nil
	cfg.Resolver = netip.MustParseAddr("192.0.2.53")
	if _, e = Compile(cfg); e == nil {
		t.Fatal("overlapping upstream")
	}
}
