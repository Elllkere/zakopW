package main

import (
	"context"
	"log"
	"net"
	"net/netip"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
)

// Only two named HTTPS destinations. Guest IPv4/IPv6 aliases are routed
// off-link. The relay forwards TCP bytes over the host's ordinary IPv4 path.
func onlineFixture() (*stack.Stack, *channel.Endpoint) {
	ips := []string{"10.77.0.2", "fd77::2", "10.78.0.2", "fd78::2", "10.77.0.53", "203.0.113.2", "203.0.113.21", "2001:db8:77::21"}
	m := sites{}
	for host, aliases := range map[string][]string{"www.google.com": {"81"}, "example.com": {"82", "83"}} {
		ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
		list, e := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
		cancel()
		var ip netip.Addr
		for _, a := range list {
			a = a.Unmap()
			if !a.Is4() || !a.IsGlobalUnicast() || a.IsPrivate() || a.As4()[0] == 0 || a.As4()[0] >= 224 || netip.MustParsePrefix("100.64.0.0/10").Contains(a) || netip.MustParsePrefix("198.18.0.0/15").Contains(a) || wan4.Contains(a) {
				continue
			}
			ip = a
			break
		}
		if !ip.IsValid() {
			log.Fatalf("no usable IPv4 for %s: %v", host, e)
		}
		log.Printf("SITE %s %s", host, ip)
		for _, alias := range aliases {
			for _, prefix := range []string{"203.0.113.", "2001:db8:77::"} {
				ips = append(ips, prefix+alias)
				m[prefix+alias] = ip
			}
		}
	}
	s, ch := network("\x52\x54\x00\x77\x00\x02", ips)
	for alias, ip := range m {
		m.tcpBridge(s, alias, ip.String(), 443)
	}
	m.tcpBridge(s, "203.0.113.2", "", 1080)
	return s, ch
}
