package main

import (
	"net/netip"
	"slices"
	"testing"
	"zakopw/internal/policy"
)

func TestPlanRetirement(t *testing.T) {
	paths := []string{`C:\Lab\old.exe`, `C:\Lab\new.exe`}
	plan := func(i int, rule, ip string) policy.Plan {
		p, e := policy.Compile(policy.Config{Mode: "selective", Server: netip.MustParseAddrPort("203.0.113.2:1080"), Resolver: netip.MustParseAddr("10.77.0.53"), Processes: []string{paths[i]}, Domains: []string{rule}, Prefixes: []string{ip}})
		if e != nil {
			t.Fatal(e)
		}
		return p
	}
	old, next := plan(0, ".old.test", "203.0.113.20"), plan(1, "*.cdn.test", "203.0.113.21")
	var eps []endpoint
	add := func(app int, addr string, port uint16) {
		eps = append(eps, endpoint{index: len(eps), app: app, proto: 17, port: port, peer: 443, addr: netip.MustParseAddr(addr)})
	}
	add(0, "203.0.113.22", 1001)
	add(1, "203.0.113.22", 1002)
	add(2, "203.0.113.20", 1003)
	add(2, "203.0.113.21", 1004)
	add(2, "192.0.2.3", 1005)
	add(0, "203.0.113.21", 1006) // still selected by IP
	add(1, "203.0.113.20", 1007) // still selected by process
	add(0, "127.0.0.1", 1008)
	add(2, "10.77.0.21", 1009) // no domain attribution
	add(2, "192.0.2.4", 1010)  // ambiguous host
	if got := planRetirement(old, next, paths, eps); !slices.Equal(got, []int{0, 1, 2, 3, 4, 9}) {
		t.Fatal(got)
	}
	next.Domains = old.Domains
	if got := planRetirement(old, next, paths, eps); !slices.Equal(got, []int{0, 1, 2, 3}) {
		t.Fatal(got)
	}
}
