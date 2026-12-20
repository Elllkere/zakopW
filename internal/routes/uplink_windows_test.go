package routes

import (
	"net/netip"
	"testing"
)

func TestAdapterDNS(t *testing.T) {
	var servers []netip.Addr
	for _, s := range []string{"127.0.0.1", "::1", "169.254.1.1", "fe80::1%12", "172.31.254.1", "192.0.2.5", "198.18.1.1"} {
		servers = append(servers, netip.MustParseAddr(s))
	}
	if got := firstResolver(servers, false); got.IsValid() {
		t.Fatalf("unsafe DNS %v", got)
	}
	servers = append(servers, netip.MustParseAddr("::ffff:10.0.3.3"), netip.MustParseAddr("fd77::53"))
	if got := firstResolver(servers, false); got.String() != "10.0.3.3" {
		t.Fatal(got)
	}
	if got := firstResolver(servers, true); got.String() != "fd77::53" {
		t.Fatal(got)
	}
}
