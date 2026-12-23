package main

import (
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"

	"zakopw/internal/policy"
)

type endpoint struct {
	index, app, proto int
	port, peer        uint16
	addr              netip.Addr
}

func appMatch(p policy.Plan, path string) bool {
	for _, a := range p.Apps() {
		if strings.EqualFold(a, path) {
			return true
		}
	}
	return false
}
func planRetirement(old, next policy.Plan, paths []string, eps []endpoint) []int {
	var result []int
	extraPeers := make(map[netip.AddrPort]bool)
	for _, proxy := range old.RuleProxies {
		extraPeers[proxy.Server] = true
		if proxy.Balance != nil {
			for _, ep := range proxy.Balance.Endpoints {
				extraPeers[ep] = true
			}
		}
	}
	domainsChanged := !old.SameDomains(next)
	fake4, fake6 := netip.MustParsePrefix(old.FakeRange4()), netip.MustParsePrefix(policy.Fake6)
	for _, ep := range eps {
		peer := netip.AddrPortFrom(ep.addr, ep.peer)
		if extraPeers[peer] || slices.Contains(old.Downloads, peer) || old.Balance != nil && slices.Contains(old.Balance.Endpoints, peer) {
			continue
		}
		if !ep.addr.IsGlobalUnicast() || ep.addr.Is4In6() || ep.addr == old.Server.Addr() && ep.peer == old.Server.Port() || ep.addr == old.Resolver && ep.peer == 53 {
			continue
		}
		path := ""
		if ep.app < len(paths) {
			path = paths[ep.app]
		}
		fake := fake4.Contains(ep.addr) || fake6.Contains(ep.addr)
		was := appMatch(old, path) || old.Routes.Contains(ep.addr)
		now := appMatch(next, path) || next.Routes.Contains(ep.addr)
		// A changed DNS set invalidates the old FakeIP destinations. Leave
		// sockets to real addresses on their original path when still selected.
		if (fake && domainsChanged) || (!fake && was != now) {
			result = append(result, ep.index)
		}
	}
	return result
}
func (l *wfpLease) snapshot(old, next policy.Plan) ([]string, []endpoint, error) {
	paths := append(append([]string{}, old.Apps()...), next.Apps()...)
	var b strings.Builder
	fmt.Fprintf(&b, "S%d\n", len(paths))
	for _, path := range paths {
		fmt.Fprintln(&b, path)
	}
	if _, e := io.WriteString(l.input, b.String()); e != nil {
		return nil, nil, e
	}
	timer := time.NewTimer(4 * time.Second)
	defer timer.Stop()
	var eps []endpoint
	for {
		select {
		case <-timer.C:
			return nil, nil, fmt.Errorf("endpoint snapshot timeout")
		case line := <-l.replies:
			if line == "SNAPSHOT" {
				return paths, eps, nil
			}
			var ep endpoint
			var addr string
			_, e := fmt.Sscanf(line, "FLOW %d %d %d %d %s %d", &ep.index, &ep.app, &ep.proto, &ep.port, &addr, &ep.peer)
			if e != nil || ep.index != len(eps) || ep.app < 0 || ep.app > len(paths) {
				return nil, nil, fmt.Errorf("invalid WFP endpoint: %s", line)
			}
			ep.addr, e = netip.ParseAddr(addr)
			if e != nil {
				return nil, nil, e
			}
			eps = append(eps, ep)
		}
	}
}
func (l *wfpLease) retire(indices []int) error {
	var b strings.Builder
	fmt.Fprintf(&b, "X%d\n", len(indices))
	for _, v := range indices {
		fmt.Fprintln(&b, v)
	}
	if _, e := io.WriteString(l.input, b.String()); e != nil {
		return e
	}
	select {
	case line := <-l.replies:
		if _, e := fmt.Sscanf(line, "ACTIVE %d", &l.active); e != nil {
			return fmt.Errorf("WFP retirement: %s", line)
		}
		return nil
	case <-time.After(4 * time.Second):
		return fmt.Errorf("WFP retirement timeout")
	}
}
