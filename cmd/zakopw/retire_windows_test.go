package main

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"zakopw/internal/policy"
)

func TestOnlySingleSessionID(t *testing.T) {
	t.Setenv(secretEnv, "")
	if _, err := coreCall(context.Background(), ""); err == nil {
		t.Fatal("missing credential accepted")
	}
	t.Setenv(secretEnv, "test")
	for _, bad := range []string{"../connections", "/", strings.Repeat("/", 36), "1234?test"} {
		if _, err := coreCall(context.Background(), bad); err == nil || !strings.Contains(err.Error(), "invalid core session ID") {
			t.Fatal(bad, err)
		}
	}
}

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
	var flows []coreFlow
	flow := func(id, port, host, dst string) {
		f := coreFlow{ID: id}
		m := &f.Metadata
		m.Type = "tun/capture"
		m.SourceIP = "172.31.254.1"
		m.DestinationIP = dst
		m.Network = "udp"
		m.SourcePort = port
		m.DestinationPort = "443"
		m.Host = host
		flows = append(flows, f)
	}
	flow("app", "1001", "", "203.0.113.22")
	flow("ip", "1003", "", "203.0.113.20")
	flow("domain", "1005", "X.OLD.test.", "")
	flow("one", "1010", "y.old.test", "")
	flow("two", "1010", "z.old.test", "")
	got := planRetirement(old, next, paths, eps, flows)
	if !slices.Equal(got.indices, []int{0, 1, 2, 3, 4}) || !slices.Equal(got.ids, []string{"app", "ip", "domain"}) {
		t.Fatal(got)
	}
	if result := planRetirement(old, old, paths, eps, flows); len(result.indices)+len(result.ids) != 0 {
		t.Fatal(result)
	}
	if domainMatch(next, "cdn.test") || !domainMatch(next, "x.cdn.test") || !domainMatch(old, "old.test") || domainMatch(old, "nold.test") {
		t.Fatal("domain boundaries")
	}
}
