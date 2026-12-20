package policy

import (
	"errors"
	"testing"
)

func TestAutomaticDNS(t *testing.T) {
	p := Plan{Config: fixture(), Proxy: Object{"protocol": "vless"}}
	check := func(want string, tunnel bool) {
		t.Helper()
		servers, out, rules, e := p.XrayDNS()
		if e != nil || len(servers) != 1 {
			t.Fatal(e, servers)
		}
		if tunnel {
			if out[0]["settings"].(Object)["redirect"] != want || out[0]["streamSettings"].(Object)["sockopt"].(Object)["dialerProxy"] != "upstream" {
				t.Fatal(out)
			}
		} else if servers[0]["address"] != want || rules[0]["outboundTag"] != "direct" {
			t.Fatal(servers, rules)
		}
	}
	check(p.Resolver.String(), false)
	p.Mode = "global"
	check("8.8.8.8:443", true)
	p.DNS = DNSSettings{Protocol: "https", Provider: "cloudflare", Route: "proxy"}
	check("1.1.1.1:443", true)
	p.DNS = DNSSettings{Protocol: "system"}
	check(p.Resolver.String(), false)
}
func TestGlobalIPv4DNS(t *testing.T) {
	p := Plan{Config: fixture(), IPv4OnlyUplink: true}
	if p.testCore(53)["dns"].(Object)["queryStrategy"] != nil {
		t.Fatal("selective AAAA")
	}
	p.Mode = "global"
	for _, v4 := range []bool{true, false} {
		p.IPv4OnlyUplink = v4
		rules := p.testCore(53)["outbounds"].([]Object)[1]["settings"].(Object)["rules"].([]Object)
		if rules[len(rules)-1]["action"] != "hijack" || (len(rules) == 2) != v4 || v4 && (rules[0]["qType"] != 28 || rules[0]["rCode"] != 0 || rules[0]["action"] != "return") {
			t.Fatal(rules)
		}
	}
}
func TestDNSOptions(t *testing.T) {
	for _, d := range []DNSSettings{{Protocol: "tls", Provider: "arbitrary", Route: "proxy"}, {Protocol: "udp", Provider: "cloudflare", Route: "other"}, {Protocol: "system", Fallback: true}, {Protocol: "raw"}, {Provider: "google"}} {
		c := fixture()
		c.DNS = d
		if _, e := Compile(c); !errors.Is(e, ErrDNS) {
			t.Fatal(d, e)
		}
	}
	for _, mode := range []string{"global", "selective"} {
		for _, proto := range []string{"tls", "https", "udp", "tcp"} {
			for _, route := range []string{"proxy", "direct"} {
				c := fixture()
				c.Mode = mode
				c.DNS = DNSSettings{Protocol: proto, Provider: "google", Route: route, Fallback: true}
				p, e := Compile(c)
				if e != nil {
					t.Fatal(e)
				}
				providers, out, rules, e := p.XrayDNS()
				if e != nil || len(providers) != 2 || providers[0]["timeoutMs"] != 2000 || len(rules) != 2 {
					t.Fatal(providers, rules, e)
				}
				for i, row := range rules {
					if proto == "tls" || proto == "https" {
						stream := out[i]["streamSettings"].(Object)
						if stream["security"] != "tls" || (stream["sockopt"] != nil) != (route == "proxy") || stream["tlsSettings"].(Object)["disableSystemRoot"] != true {
							t.Fatal(stream)
						}
					} else if (row["outboundTag"] == "upstream") != (route == "proxy") {
						t.Fatal(row)
					}
				}
			}
		}
	}
	c := fixture()
	c.Rules = []Rule{{Action: "proxy", Prefixes: []string{"1.1.1.0/24"}}}
	c.DNS = DNSSettings{Protocol: "https", Provider: "google", Route: "direct", Fallback: true}
	if _, err := Compile(c); !errors.Is(err, ErrDNSLoop) {
		t.Fatal(err)
	}
	c.DNS.Fallback = false
	if _, err := Compile(c); err != nil {
		t.Fatal(err)
	}
	c.DNS.Provider = "cloudflare"
	if _, err := Compile(c); !errors.Is(err, ErrDNSLoop) {
		t.Fatal(err)
	}
	c.DNS.Route = "proxy"
	if _, err := Compile(c); err != nil {
		t.Fatal(err)
	}
}
