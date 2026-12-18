package policy

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// A literal substring has no finite set of NRPT suffixes. Only a guest
// session with such a rule receives all Windows DNS Client queries.
// The core makes the final distinction between a suffix and its bare apex.
func (p Plan) DNSNamespaces() []string {
	if len(p.Keywords)+len(p.Patterns) > 0 {
		return []string{"."}
	}
	names := slices.Clone(p.Exact)
	for _, name := range p.Suffix {
		names = append(names, name, "."+name)
	}
	for _, name := range p.Subdomains {
		names = append(names, "."+name)
	}
	slices.Sort(names)
	return slices.Compact(names)
}

type Object = map[string]any

// Core is a generated runtime configuration, never the source of user rules.
func (p Plan) Core() Object {
	return p.core(15353)
}

func (p Plan) SystemDNSCore() Object { return p.core(53) }

const DomainFile = "zakopw-domains.json"

func (p Plan) DomainSet() (Object, string) {
	hash := sha256.Sum256([]byte(strings.Join(p.Domains, "\n")))
	marker := fmt.Sprintf("zw-%x.invalid", hash[:12])
	r := Object{}
	p.Exact = append(slices.Clone(p.Exact), marker)
	p.domainFields(r)
	return Object{"version": 3, "rules": []Object{r}}, marker
}

// Keep reserved pools routed across empty domain lists for cached FakeIPs.
func (p Plan) LiveDNS() (Plan, error) {
	if !p.WFP() || len(p.DNSNamespaces()) > 64 {
		return Plan{}, fmt.Errorf("require WFP with at most 64 DNS namespaces")
	}
	if len(p.Domains) == 0 {
		p.Routes = Compact(append(slices.Clone(p.Routes), netip.MustParsePrefix(p.FakeRange4()), netip.MustParsePrefix(Fake6)))
	}
	if len(p.Routes) > 256 {
		return Plan{}, fmt.Errorf("too many destination rules")
	}
	return p, nil
}

func (p Plan) core(dnsPort int) Object {
	global := p.Mode == "global"
	tun := Object{"type": "tun", "tag": "capture", "interface_name": Adapter, "address": []string{Local4, Local6}, "mtu": 1400, "stack": "mixed", "auto_route": global, "strict_route": global, "dns_mode": "disabled"}
	if p.WFP() {
		tun["stack"] = "gvisor"
		// Different EXEs can reuse a local UDP port with different remote
		// IPs. Never reuse that association across distinct destinations.
		tun["udp_mapping"] = "address_and_port_dependent"
	}
	upstream := Object{"tag": "real", "type": "udp", "server": p.Resolver.String()}
	dns := Object{"final": "real", "servers": []Object{upstream}}
	// With WFP, the two non-TUN defaults and source guard are mandatory.
	// Let Windows select the current egress for each new proxy socket. Binding
	// to sing-box's cached interface can keep using a superseded gateway.
	route := Object{"default_domain_resolver": "real", "auto_detect_interface": !p.WFP(), "final": "upstream"}
	in := []Object{tun}
	if global {
		tun["dns_mode"] = "hijack"
		upstream["detour"] = "upstream"
		route["rules"] = []Object{{"port": 53, "action": "hijack-dns"}}
	} else if len(p.Domains) > 0 || dnsPort == 53 {
		in = append(in, Object{"type": "direct", "tag": "lab-dns", "listen": "127.0.0.1", "listen_port": dnsPort})
		route["rules"] = []Object{{"inbound": "lab-dns", "action": "hijack-dns"}}
		dns["servers"] = []Object{upstream, {"type": "fakeip", "tag": "fake", "inet4_range": p.FakeRange4(), "inet6_range": Fake6}}
		r := Object{"query_type": []string{"A", "AAAA"}, "action": "route", "server": "fake"}
		p.domainFields(r)
		dns["rules"] = []Object{r}
		if dnsPort == 53 {
			route["rule_set"] = []Object{{"tag": "selected-domains", "type": "local", "format": "source", "path": DomainFile}}
			dns["disable_cache"] = true
			dns["rules"] = []Object{{"query_type": []string{"A", "AAAA"}, "rule_set": "selected-domains", "action": "route", "server": "fake"}}
		}
	}
	up := p.Proxy
	if up == nil {
		up = Object{"tag": "upstream", "type": "socks", "version": "5", "server": p.Server.Addr().String(), "server_port": p.Server.Port()}
	}
	out := []Object{up}
	if len(p.Rules) > 0 {
		out = p.orderedCore(route, out)
	}
	return Object{"log": Object{"level": "info"}, "inbounds": in, "dns": dns, "route": route,
		"outbounds": out}
}
