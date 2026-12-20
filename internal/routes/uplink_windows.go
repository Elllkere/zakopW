package routes

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"

	"golang.org/x/sys/windows"
	ip "golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"zakopw/internal/policy"
)

type Network struct {
	Key      string
	Resolver netip.Addr
	IPv4Only bool
}

func firstResolver(addresses []netip.Addr, v6Only bool) netip.Addr {
	for _, addr := range addresses {
		addr = addr.Unmap()
		if !addr.IsGlobalUnicast() || addr.Zone() != "" || v6Only && !addr.Is6() {
			continue
		}
		reserved := false
		for _, cidr := range []string{policy.Local4, policy.Local6, policy.RouterFake4, policy.Fake4, policy.Fake6} {
			if netip.MustParsePrefix(cidr).Contains(addr) {
				reserved = true
				break
			}
		}
		if !reserved {
			return addr
		}
	}
	return netip.Addr{}
}

// Observe Windows' default interfaces without adding routes, probing remote
// hosts, or counting unrelated traffic. Ignore our WFP fallback defaults.
func Uplink() Network {
	rows, e := ip.GetIPForwardTable2(windows.AF_UNSPEC)
	if e != nil {
		return Network{}
	}
	type best struct {
		score uint64
		id    ip.LUID
		path  string
	}
	var paths [2]best
	for _, row := range rows {
		prefix := row.DestinationPrefix.Prefix()
		if row.ValidLifetime == 0 || prefix.Bits() != 0 {
			continue
		}
		i, family := 0, ip.AddressFamily(windows.AF_INET)
		if prefix.Addr().Is6() {
			i, family = 1, windows.AF_INET6
		}
		link, err := row.InterfaceLUID.IPInterface(family)
		if err != nil || !link.Connected || link.DisableDefaultRoutes {
			continue
		}
		nic, err := net.InterfaceByIndex(int(row.InterfaceIndex))
		if err != nil || nic.Name == policy.Adapter {
			continue
		}
		score := uint64(row.Metric) + uint64(link.Metric)
		key := fmt.Sprint(row.InterfaceLUID, "/", row.NextHop.Addr())
		// IPv6 privacy addresses rotate regularly. Track the gateway there.
		if i == 0 {
			var ips []string
			addresses, err := nic.Addrs()
			if err != nil {
				continue
			}
			for _, address := range addresses {
				if addr, ok := address.(*net.IPNet); ok && addr.IP.To4() != nil {
					ips = append(ips, addr.String())
				}
			}
			sort.Strings(ips)
			key += "/" + strings.Join(ips, ",")
		}
		if b := paths[i]; b.path == "" || score < b.score || (score == b.score && key < b.path) {
			paths[i] = best{score, row.InterfaceLUID, key}
		}
	}
	selected := paths[0]
	if selected.path == "" {
		selected = paths[1]
	}
	if selected.path == "" {
		return Network{}
	}
	// Use only DNS addresses on the winning adapter. Never fall back to a
	// different interface or public resolver when the active DNS is unusable.
	servers, err := selected.id.DNS()
	if err != nil {
		return Network{}
	}
	resolver := firstResolver(servers, paths[0].path == "")
	if !resolver.IsValid() {
		return Network{}
	}
	return Network{Key: paths[0].path + "|" + paths[1].path + "|" + resolver.String(), Resolver: resolver, IPv4Only: paths[0].path != "" && paths[1].path == ""}
}
