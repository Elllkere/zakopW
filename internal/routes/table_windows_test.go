package routes

import (
	"net/netip"
	"testing"

	ip "golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"zakopw/internal/policy"
)

func TestTableConflicts(t *testing.T) {
	table := Table{luid: 42}
	want := policy.Prefixes{netip.MustParsePrefix("203.0.113.0/24")}
	for _, tc := range []struct {
		prefix          string
		nic             ip.LUID
		owned, conflict bool
	}{
		{"0.0.0.0/0", 7, false, false},
		{"203.0.112.0/23", 7, false, false},
		{"203.0.113.0/24", 7, false, true},
		{"203.0.113.9/32", 7, false, true},
		{"203.0.113.0/24", 42, true, false},
		{"198.51.100.0/24", 42, false, true},
		{"0.0.0.0/0", 42, false, true},
	} {
		r := ip.MibIPforwardRow2{InterfaceLUID: tc.nic, Metric: metric, Protocol: ip.RouteProtocolNetMgmt}
		p := netip.MustParsePrefix(tc.prefix)
		if e := r.DestinationPrefix.SetPrefix(p); e != nil {
			t.Fatal(e)
		}
		if e := r.NextHop.SetAddr(gateway(p)); e != nil {
			t.Fatal(e)
		}
		err := table.checkRows([]ip.MibIPforwardRow2{r}, want, map[netip.Prefix]bool{p: tc.owned})
		if (err != nil) != tc.conflict {
			t.Errorf("%+v => %v", tc, err)
		}
	}
}

func TestHybridBackups(t *testing.T) {
	table := Table{luid: 42, dual: true}
	want := table.Managed(policy.Prefixes{netip.MustParsePrefix("203.0.113.0/24")})
	if len(want) != 3 || table.metric(want[0]) != metric || table.lease() != 20 {
		t.Fatal(want)
	}
	for _, p := range backups {
		r := ip.MibIPforwardRow2{InterfaceLUID: 42, Metric: backupMetric, Protocol: ip.RouteProtocolNetMgmt}
		if e := r.DestinationPrefix.SetPrefix(p); e != nil {
			t.Fatal(e)
		}
		if e := r.NextHop.SetAddr(gateway(p)); e != nil {
			t.Fatal(e)
		}
		rows := []ip.MibIPforwardRow2{r}
		if e := table.checkRows(rows, want, nil); e == nil {
			t.Fatal("accepted foreign backup")
		}
		owned := map[netip.Prefix]bool{p: true}
		if e := table.checkRows(rows, want, owned); e != nil {
			t.Fatal(e)
		}
		rows[0].Metric = metric
		if e := table.checkRows(rows, want, owned); e == nil {
			t.Fatal("accepted changed metric")
		}
		rows[0].InterfaceLUID = 7
		if e := table.checkRows(rows, want, owned); e != nil {
			t.Fatal(e)
		}
		if e := (Table{}).checkRows(nil, want, nil); e == nil {
			t.Fatal("ordinary mode accepted defaults")
		}
	}
}

func TestIPv4OnlyNeverInstallsIPv6Default(t *testing.T) {
	table := Table{luid: 42, dual: true, ipv4Only: true}
	ps := table.Managed(policy.Prefixes{netip.MustParsePrefix("203.0.113.0/24")})
	if len(ps) != 2 || ps[1] != backups[0] || table.checkRows(nil, ps, nil) != nil {
		t.Fatal(ps)
	}
	if table.checkRows(nil, append(ps, backups[1]), nil) == nil {
		t.Fatal("IPv6 backup allowed")
	}
	r := ip.MibIPforwardRow2{InterfaceLUID: 42, ValidLifetime: 30}
	if err := r.DestinationPrefix.SetPrefix(backups[1]); err != nil {
		t.Fatal(err)
	}
	if hasIPv6Default([]ip.MibIPforwardRow2{r}, 42) {
		t.Fatal("own default")
	}
	r.InterfaceLUID = 16
	if !hasIPv6Default([]ip.MibIPforwardRow2{r}, 42) {
		t.Fatal("external default missed")
	}
	r.ValidLifetime = 0
	if hasIPv6Default([]ip.MibIPforwardRow2{r}, 42) {
		t.Fatal("expired default")
	}
}
