package policy

import (
	"errors"
	"net/netip"
	"slices"
)

// DNSSettings holds matching primary and backup transports. The zero
// value selects the current automatic policy, including for older profiles.
type DNSSettings struct {
	Protocol string        `json:"protocol"`
	Provider string        `json:"provider"`
	Route    string        `json:"route"`
	Fallback bool          `json:"fallback"`
	Backup   string        `json:"backup,omitempty"`
	Custom   []DNSProvider `json:"custom,omitempty"`
}

var ErrDNS = errors.New("Недопустимые параметры DNS.")
var ErrDNSLoop = errors.New("IP прямого DNS попадает под захват. Выберите DNS через прокси или измените IP-правило.")

func (d DNSSettings) Valid() bool { return d.Validate() == nil }
func (d DNSSettings) manual() bool {
	return d.Protocol != "" && d.Protocol != "system"
}
func (d DNSSettings) Equal(o DNSSettings) bool {
	return d.Protocol == o.Protocol && d.Provider == o.Provider && d.Route == o.Route && d.Fallback == o.Fallback && d.Backup == o.Backup && slices.Equal(d.Custom, o.Custom)
}
func (d DNSSettings) checkRoutes(routes Prefixes) error {
	if d.Route != "direct" {
		return nil
	}
	ids := []string{d.Provider}
	if d.Fallback {
		ids = append(ids, d.backupID())
	}
	for _, id := range ids {
		ep, err := d.endpoint(id)
		if err != nil {
			return err
		}
		ip, err := netip.ParseAddr(ep.addr)
		if err != nil || routes.Contains(ip) {
			return ErrDNSLoop
		}
	}
	return nil
}

func (p Plan) dnsSettings() DNSSettings {
	if p.DNS.Protocol == "" && p.Mode == "global" && p.Proxy != nil {
		return DNSSettings{Protocol: "https", Provider: "google", Route: "proxy"}
	}
	return p.DNS
}
