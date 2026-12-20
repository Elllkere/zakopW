package policy

import (
	"net"
	"strconv"

	"zakopw/internal/layout"
)

// XrayDNS builds the real resolvers. The TUN config adds FakeDNS ahead of
// these for selective capture. Resolver routes precede application rules.
func (p Plan) XrayDNS() (servers, outbounds, rules []Object, err error) {
	if err := p.DNS.Validate(); err != nil {
		return nil, nil, nil, err
	}
	d := p.dnsSettings()
	ids := []string{d.Provider}
	if d.Fallback {
		ids = append(ids, d.backupID())
	}
	for i, id := range ids {
		ep := dnsEndpoint{addr: p.Resolver.String(), port: 53}
		if id != "" {
			ep, err = d.endpoint(id)
			if err != nil {
				return nil, nil, nil, err
			}
		}
		tag := "zw-resolver-primary"
		if i == 1 {
			tag = "zw-resolver-backup"
		}
		server := Object{"tag": tag}
		if i == 0 && d.Fallback {
			server["timeoutMs"] = 2000
		}
		port := strconv.Itoa(int(ep.port))
		dest := net.JoinHostPort(ep.addr, port)
		switch d.Protocol {
		case "https":
			server["address"] = "h2c://" + net.JoinHostPort(ep.name, port) + ep.path
		case "tcp", "tls":
			server["address"] = "tcp://" + dest
		default:
			server["address"], server["port"] = ep.addr, ep.port
		}
		target := "upstream"
		if ep.name != "" {
			// Xray encodes DNS (TCP framing or HTTP/2) first. TLS wraps
			// the result before direct delivery or dispatch through VLESS.
			target = "tls-" + tag
			alpn := "dot"
			if d.Protocol == "https" {
				alpn = "h2"
			}
			tls := Object{"serverName": ep.name, "alpn": []string{alpn}, "disableSystemRoot": true,
				"certificates": []Object{{"usage": "verify", "oneTimeLoading": true, "certificateFile": layout.XrayRoots()}}}
			if d.Protocol == "tls" {
				// The default browser ClientHello overrides the DoT ALPN.
				tls["fingerprint"] = "hellogolang"
			}
			stream := Object{"security": "tls", "tlsSettings": tls}
			if d.Route == "proxy" {
				stream["sockopt"] = Object{"dialerProxy": "upstream"}
			}
			outbounds = append(outbounds, Object{"tag": target, "protocol": "freedom",
				"settings": Object{"redirect": dest}, "streamSettings": stream})
		} else if d.Route != "proxy" {
			target = "direct"
			if i == 0 {
				outbounds = append(outbounds, Object{"protocol": "freedom", "tag": target})
			}
		}
		servers = append(servers, server)
		rules = append(rules, Object{"type": "field", "inboundTag": []string{tag}, "outboundTag": target})
	}
	return servers, outbounds, rules, nil
}
