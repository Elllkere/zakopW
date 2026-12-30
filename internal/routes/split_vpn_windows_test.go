package routes

import (
	"net/netip"
	"slices"
	"testing"

	ip "golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"zakopw/internal/policy"
)

// Model routes on an independent split-tunnel interface. No live adapters,
// VPN software or real corporate destinations are needed for this check.
func TestSplitVPNRoutes(t *testing.T) {
	table := Table{luid: 42, dual: true}
	for _, tc := range []struct {
		name, capture, vpn string
		conflict           bool
	}{
		{"process-only", "", "10.40.0.0/16", false},
		{"separate", "203.0.113.0/24", "10.40.0.0/16", false},
		{"equal", "10.40.0.0/16", "10.40.0.0/16", true},
		{"vpn-more-specific", "10.40.0.0/16", "10.40.1.0/24", true},
		{"fake-ip-collision", "", "192.0.2.9/32", true},
		{"ipv6-separate", "", "fd00:40::/48", false},
		{"ipv6-fake-ip-collision", "", "2001:2::9/128", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := policy.Rule{Action: "proxy", Processes: []string{"player.exe"}}
			if tc.capture != "" {
				r.Prefixes = []string{tc.capture}
			}
			p, err := policy.Compile(policy.Config{
				Mode: "selective", Server: netip.MustParseAddrPort("198.51.100.10:443"),
				Resolver: netip.MustParseAddr("198.51.100.53"), Rules: []policy.Rule{r},
			})
			if err != nil {
				t.Fatal(err)
			}
			p, err = p.LiveDNS()
			if err != nil {
				t.Fatal(err)
			}
			if len(p.DNSNamespaces()) != 0 || !slices.Equal(p.ProcessNames, []string{"player.exe"}) {
				t.Fatal("automatic DNS or process capture widened")
			}
			row := ip.MibIPforwardRow2{InterfaceLUID: 7, ValidLifetime: 300, Protocol: ip.RouteProtocolNetMgmt}
			if err := row.DestinationPrefix.SetPrefix(netip.MustParsePrefix(tc.vpn)); err != nil {
				t.Fatal(err)
			}
			err = table.checkRows([]ip.MibIPforwardRow2{row}, table.Managed(p.Routes), nil)
			if (err != nil) != tc.conflict {
				t.Fatalf("expected conflict %v, got %v", tc.conflict, err)
			}
		})
	}
}
