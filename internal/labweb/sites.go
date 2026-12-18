// Package labweb supplies only the disposable VM's off-link test addresses.
package labweb

import (
	"net/netip"
	"time"
	"zakopw/internal/health"
)

func Checker(timeout time.Duration) (health.Checker, error) {
	return health.New(timeout, "roots.pem")
}

func Sites(v6 bool) []health.Endpoint {
	prefix := "203.0.113."
	if v6 {
		prefix = "2001:db8:77::"
	}
	return []health.Endpoint{
		{IP: netip.MustParseAddr(prefix + "81"), Host: "www.google.com", Path: "/generate_204"},
		{IP: netip.MustParseAddr(prefix + "82"), Host: "example.com", Path: "/", Marker: "<title>Example Domain</title>"},
	}
}

func Application(v6 bool) health.Endpoint {
	t := Sites(v6)[1]
	t.IP = netip.MustParseAddr("203.0.113.83")
	if v6 {
		t.IP = netip.MustParseAddr("2001:db8:77::83")
	}
	return t
}
