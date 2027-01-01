package policy

import (
	"errors"
	"maps"
	"net/netip"
	"strconv"
)

// Only the router pool and the client's own FakeIP ranges may have their
// destination restored. In particular a real IP with an SNI stays pinned.
func excludedIPs(pools []netip.Prefix) []string {
	var excluded []string
	var visit func(netip.Prefix)
	visit = func(p netip.Prefix) {
		for _, pool := range pools {
			if !pool.Overlaps(p) {
				continue
			}
			if pool.Bits() <= p.Bits() {
				return
			}
			bits := p.Bits()
			right := p.Addr().AsSlice()
			right[bits/8] |= 128 >> uint(bits%8)
			a, _ := netip.AddrFromSlice(right)
			visit(netip.PrefixFrom(p.Addr(), bits+1))
			visit(netip.PrefixFrom(a, bits+1))
			return
		}
		excluded = append(excluded, p.String())
	}
	visit(netip.MustParsePrefix("0.0.0.0/0"))
	visit(netip.MustParsePrefix("::/0"))
	return excluded
}

// A zero dnsPort omits the selective loopback listener. The internal DNS
// client and FakeIP pools are still needed for routing and cached addresses.
func (p Plan) XrayCore(dnsPort int, ordered bool) (Object, error) {
	type obj = Object
	proxy := p.Proxy
	if proxy == nil && p.Server.IsValid() {
		proxy = obj{"tag": "upstream", "protocol": "socks", "settings": obj{"address": p.Server.Addr().String(), "port": p.Server.Port()}}
	}
	switch proxy["protocol"] {
	case "vless", "socks", "shadowsocks", "trojan", "hysteria":
	default:
		return nil, errors.New("unsupported Xray protocol")
	}
	if !ordered && !p.DNS.Equal(DNSSettings{}) {
		return nil, errors.New("manual DNS requires the xray-rules build")
	}
	if p.Rules != nil && !ordered {
		return nil, errors.New("ordered rules require the xray-rules build")
	}
	tun := obj{"name": Adapter, "mtu": 1400, "gateway": []string{Local4, Local6}}
	capture := obj{"protocol": "tun", "tag": "capture", "settings": tun}
	in := []obj{capture}
	servers, dnsExits, dnsRoutes, err := p.XrayDNS()
	if err != nil {
		return nil, err
	}
	dns := obj{"servers": servers, "enableParallelQuery": false}
	dnsRule := obj{"type": "field", "outboundTag": "dns-out"}
	dnsOut := obj{}
	out := []obj{proxy, {"protocol": "dns", "tag": "dns-out", "settings": dnsOut}}
	out = append(out, dnsExits...)
	rules := dnsRoutes
	if p.Mode == "global" || dnsPort != 0 {
		rules = append([]obj{dnsRule}, rules...)
	}
	routing := obj{}
	cfg := obj{"log": obj{"loglevel": "warning"}, "dns": dns}
	pools := []netip.Prefix{netip.MustParsePrefix(RouterFake4)}
	sniff := []string{"http", "tls", "quic"}
	if p.Mode == "global" {
		tun["autoSystemRoutingTable"] = []string{"0.0.0.0/0", "::/0"}
		tun["autoOutboundsInterface"] = "auto"
		tun["autoSystemWfpBlockLeak"] = []string{"dns", "misconfigtun"}
		tun["dns"] = []string{"172.31.254.2"}
		dnsRule["inboundTag"] = []string{"capture"}
		dnsRule["port"] = "53"
		if ordered {
			// A confirmed router address uses the fakedns sniff result
			// even without a local pool. ipsExcluded limits it to 198.18/15.
			sniff = append(sniff, "fakedns")
			if rows := p.GlobalBypass.routes(); len(rows) != 0 {
				rules = append(rules, rows...)
				out = append(out, obj{"tag": "global-direct", "protocol": "freedom",
					"streamSettings": obj{"sockopt": obj{"domainStrategy": "ForceIP"}}})
			}
		}
		if p.IPv4OnlyUplink {
			dns["queryStrategy"] = "UseIPv4"
			dnsOut["rules"] = []obj{{"qType": 28, "action": "return", "rCode": 0}}
		}
	} else {
		if dnsPort != 0 {
			in = append(in, obj{"tag": "lab-dns", "listen": "127.0.0.1", "port": dnsPort, "protocol": "dokodemo-door", "settings": obj{"address": p.Resolver.String(), "port": 53, "network": "tcp,udp"}})
			dnsRule["inboundTag"] = []string{"lab-dns"}
		}
		marker := p.DomainMarker()
		names := append([]string{"full:" + marker}, p.XrayDomains()...)
		dns["servers"] = append([]obj{{"address": "fakedns", "domains": names, "skipFallback": true}}, servers...)
		dns["disableFallbackIfMatch"] = true
		if len(p.Rules) > 0 {
			rows, resolve, bypass := p.XrayRules()
			rules = append(rules, rows...)
			out = append(out, obj{"tag": "reject", "protocol": "blackhole"})
			if resolve || bypass {
				// Internal IP matching and ForceIP skip FakeDNS. Keep the
				// configured servers available to them after FakeDNS.
				dns["disableFallbackIfMatch"] = false
			}
			if resolve {
				routing["domainStrategy"] = "IPOnDemand"
			}
			if bypass {
				// A direct exception can overlap an installed TUN prefix.
				tun["autoOutboundsInterface"] = "auto"
				out = append(out, obj{"tag": "bypass", "protocol": "freedom",
					"streamSettings": obj{"sockopt": obj{"domainStrategy": "ForceIP"}}})
			}
		}
		cfg["fakedns"] = []obj{{"ipPool": p.FakeRange4(), "poolSize": 250}, {"ipPool": Fake6, "poolSize": 4096}}
		pools = append(pools, netip.MustParsePrefix(p.FakeRange4()), netip.MustParsePrefix(Fake6))
		sniff = append(sniff, "fakedns")
	}
	if ordered {
		// Keep the IPv4-only Global AAAA exception ahead of the catch-all.
		rr, _ := dnsOut["rules"].([]obj)
		dnsOut["rules"] = append(rr, obj{"action": "hijack"})
	}
	capture["sniffing"] = obj{"enabled": true, "destOverride": sniff, "ipsExcluded": excludedIPs(pools)}
	if lan := p.LAN; lan.Enabled {
		if err := lan.Validate(); err != nil {
			return nil, err
		}
		// Xray's SOCKS inbound also accepts HTTP CONNECT. Explicit proxy
		// clients use the selected upstream, independent of TUN capture rules.
		in = append(in, obj{"tag": "lan", "protocol": "socks", "listen": lan.Address, "port": lan.Port,
			"settings": obj{"auth": "noauth", "udp": false}})
		sources := []string{"127.0.0.1/32"}
		if lan.Address != "127.0.0.1" {
			sources = append(sources, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
		}
		out = append(out, obj{"tag": "lan-reject", "protocol": "blackhole"})
		rules = append([]obj{
			{"type": "field", "inboundTag": []string{"lan"}, "sourceIP": sources, "outboundTag": "upstream"},
			{"type": "field", "inboundTag": []string{"lan"}, "outboundTag": "lan-reject"},
		}, rules...)
	}
	// Each pool gets a distinct loopback and selector. The single observatory
	// uses the main pool's probe settings, or those of the first pinned pool.
	var balancers []obj
	var selectors []string
	var ping obj
	addPool := func(b *Balance, tag, suffix, prefix string) {
		if len(balancers) == 0 {
			ping = b.Ping
		}
		inbound, pool := "balance-in"+suffix, "pool"+suffix
		out = append(out, obj{"tag": tag, "protocol": "loopback", "settings": obj{"inboundTag": inbound}})
		for i, m := range b.Members {
			node := maps.Clone(m)
			node["tag"] = prefix + strconv.Itoa(i)
			out = append(out, node)
		}
		rules = append([]obj{{"type": "field", "inboundTag": []string{inbound}, "balancerTag": pool}}, rules...)
		selectors = append(selectors, prefix)
		balancers = append(balancers, obj{"tag": pool, "selector": []string{prefix}, "fallbackTag": "pool-reject", "strategy": obj{"type": "leastLoad", "settings": b.Settings}})
	}
	if p.Balance != nil {
		out = out[1:]
		addPool(p.Balance, "upstream", "", "node-")
	}
	for i, target := range p.RuleProxies {
		suffix := "-" + strconv.Itoa(i)
		if target.Balance != nil {
			addPool(target.Balance, "upstream"+suffix, suffix, "rule"+suffix+"-node-")
			continue
		}
		node := maps.Clone(target.Proxy)
		node["tag"] = "upstream" + suffix
		out = append(out, node)
	}
	if len(balancers) > 0 {
		// An unmatched loopback dispatch must never recurse or use a different proxy.
		out = append([]obj{{"tag": "pool-reject", "protocol": "blackhole"}}, out...)
		rules = append(rules, obj{"type": "field", "inboundTag": []string{"capture"}, "outboundTag": "upstream"})
		routing["balancers"] = balancers
		cfg["burstObservatory"] = obj{"subjectSelector": selectors, "pingConfig": ping}
	}
	routing["rules"] = rules
	cfg["inbounds"], cfg["outbounds"], cfg["routing"] = in, out, routing
	return cfg, nil
}
