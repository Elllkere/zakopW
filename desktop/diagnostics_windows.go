package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"zakopw/internal/desk"
	"zakopw/internal/driver"
	"zakopw/internal/policy"
	"zakopw/internal/routes"
)

// Only fixed results cross the WebView boundary. An empty field means the
// check does not apply or its prerequisite was unavailable.
type NetworkReport struct {
	NetworkVersion                                   string
	TUN, Routes, Driver, Marker, LocalDNS, SystemDNS string
}

func diagnosticPlan(opts routing, rules Rules) (policy.Plan, error) {
	// Only reconstruct routing and the local marker. Never resolve a profile
	// or expose credentials just to inspect the installed routes.
	placeholder := netip.MustParseAddr("192.0.0.8")
	p, err := policy.Compile(policy.Config{Mode: "selective", Server: netip.AddrPortFrom(placeholder, 443), Resolver: placeholder, DNS: opts.DNS.Active(), Rules: policy.RoutingRules(rules, opts.AdvancedMode)})
	if err != nil {
		return policy.Plan{}, err
	}
	return p.LiveDNS()
}

func dnsAnswer(ips []netip.Addr, err error, marker bool) string {
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return "timeout"
		}
		var dns *net.DNSError
		if errors.As(err, &dns) {
			if dns.Timeout() {
				return "timeout"
			}
			if dns.IsNotFound {
				return "empty"
			}
		}
		return "failed"
	}
	if len(ips) == 0 {
		return "empty"
	}
	pool := netip.MustParsePrefix(policy.Fake4)
	if marker {
		if len(ips) == 1 && pool.Contains(ips[0].Unmap()) {
			return "ok"
		}
		return "unexpected"
	}
	for _, ip := range ips {
		if pool.Contains(ip.Unmap()) || netip.MustParsePrefix(policy.Fake6).Contains(ip) {
			return "fake"
		}
	}
	return "ok"
}

func probeDNS(parent context.Context, resolver *net.Resolver, name string, marker bool) string {
	ctx, cancel := context.WithTimeout(parent, 4*time.Second)
	defer cancel()
	family := "ip"
	if marker {
		family = "ip4"
	}
	ips, err := resolver.LookupNetIP(ctx, family, name+".")
	return dnsAnswer(ips, err, marker)
}

func verified(err error) string {
	if err != nil {
		return "failed"
	}
	return "ok"
}

// DiagnoseNetwork is explicitly requested from the journal. No URLs, DNS
// targets, commands or interface names are accepted from the WebView.
func (a *App) DiagnoseNetwork() (NetworkReport, error) {
	var report NetworkReport
	if desk.ControlDisabled() || a.exiting.Load() || !a.diagnosing.CompareAndSwap(false, true) {
		return report, unavailable
	}
	defer a.diagnosing.Store(false)
	rev := a.Revision()
	if a.Status() != "connected" {
		return report, unavailable
	}
	var opts routing
	rules, err := a.readRules(&opts)
	if err != nil {
		return report, unavailable
	}
	selective := opts.Mode == "selective"
	report.NetworkVersion = networkPackageVersion()
	table, err := routes.Open(selective)
	report.TUN = verified(err)
	var wg sync.WaitGroup
	// Same public hostname as the predefined Cloudflare site test.
	name := sites["cloudflare"].host
	if selective {
		driverErr := driver.Check()
		report.Driver = verified(driverErr)
		if errors.Is(driverErr, driver.Unverified) {
			report.Driver = "unknown"
		}
		p, planErr := diagnosticPlan(opts, rules)
		if planErr != nil {
			report.Routes = "unknown"
			report.Marker = "unknown"
		} else {
			if err == nil {
				report.Routes = verified(table.CheckInstalled(p.Routes))
			}
			if p.NeedsLocalDNS() {
				resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return new(net.Dialer).DialContext(ctx, network, "127.0.0.1:53")
				}}
				wg.Go(func() { report.Marker = probeDNS(a.ctx, resolver, p.DomainMarker(), true) })
				wg.Go(func() { report.LocalDNS = probeDNS(a.ctx, resolver, name, false) })
			}
		}
	} else if err == nil {
		report.Routes = verified(table.CheckGlobal())
	}
	report.SystemDNS = probeDNS(a.ctx, net.DefaultResolver, name, false)
	wg.Wait()
	if rev != a.Revision() || a.Status() != "connected" {
		return NetworkReport{}, unavailable
	}
	return report, nil
}
