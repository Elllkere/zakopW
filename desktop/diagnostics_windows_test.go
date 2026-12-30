package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"

	"zakopw/internal/policy"
)

func TestDiagnosticDNSAnswers(t *testing.T) {
	fake := netip.MustParseAddr("192.0.2.3")
	real := netip.MustParseAddr("203.0.113.8")
	for _, tc := range []struct {
		ips    []netip.Addr
		err    error
		marker bool
		want   string
	}{
		{nil, context.DeadlineExceeded, false, "timeout"},
		{nil, &net.DNSError{IsNotFound: true}, false, "empty"},
		{nil, errors.New("private details"), false, "failed"},
		{nil, nil, true, "empty"},
		{[]netip.Addr{fake}, nil, true, "ok"},
		{[]netip.Addr{real}, nil, true, "unexpected"},
		{[]netip.Addr{fake, real}, nil, true, "unexpected"},
		{[]netip.Addr{fake}, nil, false, "fake"},
		{[]netip.Addr{netip.MustParseAddr("2001:2::1")}, nil, false, "fake"},
		{[]netip.Addr{real}, nil, false, "ok"},
	} {
		if got := dnsAnswer(tc.ips, tc.err, tc.marker); got != tc.want {
			t.Errorf("got %s, want %s", got, tc.want)
		}
	}
}

func TestDiagnosticPlanBypass(t *testing.T) {
	opts := routing{Mode: "selective", DNS: policy.DNSSettings{Protocol: "https", Provider: "cloudflare", Route: "proxy"}}
	rules := Rules{{Action: "proxy", Processes: []string{"chrome.exe"}, ProcessBypass: []string{"domain:example.org"}}}
	p, err := diagnosticPlan(opts, rules)
	if err != nil {
		t.Fatal(err)
	}
	rules[0].Disabled = true
	disabled, err := diagnosticPlan(opts, rules)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(p.DNSNamespaces(), []string{"."}) || !slices.Equal(disabled.DNSNamespaces(), p.DNSNamespaces()) || disabled.DomainMarker() != p.DomainMarker() || !slices.Equal(p.Routes, disabled.Routes) {
		t.Fatal("bypass changed DNS or routes")
	}
	opts.DNS = policy.DNSSettings{}
	rules[0].Disabled = false
	automatic, err := diagnosticPlan(opts, rules)
	if err != nil || len(automatic.DNSNamespaces()) != 0 {
		t.Fatal("unexpected automatic scope", err)
	}
}
