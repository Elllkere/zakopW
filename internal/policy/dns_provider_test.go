package policy

import (
	"errors"
	"testing"
)

func TestDNSProviderEndpoints(t *testing.T) {
	for _, tc := range []struct {
		proto, address, ip, host, name, path string
		port                                 uint16
	}{
		{"https", "https://dns.example.test:8443/user/abc%20x", "", "dns.example.test", "dns.example.test", "/user/abc%20x", 8443},
		{"https", "https://dns.example.test", "2001:db8::4", "2001:db8::4", "dns.example.test", "/dns-query", 443},
		{"tls", "tls://Example.Test:8853", "10.0.0.2", "10.0.0.2", "example.test", "", 8853},
		{"tls", "example.test", "", "example.test", "example.test", "", 853},
		{"tcp", "[2001:db8::53]:5353", "", "2001:db8::53", "", "", 5353},
		{"udp", "10.0.0.2:53", "", "10.0.0.2", "", "", 53},
		{"udp", "2001:db8::3", "", "2001:db8::3", "", "", 53},
	} {
		c := fixture()
		c.DNS = DNSSettings{Protocol: tc.proto, Provider: "custom:Дом", Route: "proxy", Custom: []DNSProvider{{Name: "Дом", Protocol: tc.proto, Address: tc.address, IP: tc.ip}}}
		p, err := Compile(c)
		if err != nil {
			t.Fatal(tc, err)
		}
		ep, e := p.DNS.endpoint(p.DNS.Provider)
		if e != nil || ep.addr != tc.host || ep.port != tc.port || ep.name != tc.name || ep.path != tc.path {
			t.Fatal(tc, ep, e)
		}
	}
}
func TestDNSRejectInvalidCustom(t *testing.T) {
	for _, address := range []string{"", "http://dns.test", "https://u:pass@dns.test", "https://dns.test/?key=x", "https://dns.test#f", "https://dns.test:0", "https://dns.test:65536", "https://dns.test:", "https://dns.test/abc%0a", "https://127.0.0.1", "https://[::1]", "https://192.0.2.3", "https://172.31.254.2", "https://[fd73:616b:6f70::2]", "https://198.19.1.1", "https://dns.test\n", "https://bad name.example"} {
		if _, err := (DNSProvider{Name: "Test", Protocol: "https", Address: address}).parse(); err == nil {
			t.Fatal(address)
		}
	}
	d := DNSSettings{Protocol: "tls", Provider: "custom:Other", Route: "direct", Custom: []DNSProvider{{Name: "Other", Protocol: "tls", Address: "dns.example.test"}}}
	if !errors.Is(d.Validate(), ErrDNSIP) {
		t.Fatal(d.Validate())
	}
	d.Custom[0].IP = "127.0.0.1"
	if !errors.Is(d.Validate(), ErrDNSPin) {
		t.Fatal(d.Validate())
	}
	d.Custom[0].IP = "10.0.1.22"
	d.Custom = append(d.Custom, DNSProvider{Name: "other", Protocol: "tls", Address: "other.example.test"})
	if !errors.Is(d.Validate(), ErrDNSName) {
		t.Fatal(d.Validate())
	}
	d.Custom[1].Name = "Spare"
	d.Custom[1].IP = "10.0.2.22"
	d.Custom = append(d.Custom, DNSProvider{Name: "Spare", Protocol: "tcp", Address: "10.0.3.22"})
	d.Fallback = true
	d.Backup = d.Provider
	if !errors.Is(d.Validate(), ErrDNSBackup) {
		t.Fatal(d.Validate())
	}
	d.Backup = "custom:Spare"
	if !d.Valid() || len(d.Active().Custom) != 2 {
		t.Fatal(d.Validate())
	}
	c := fixture()
	c.DNS = d
	c.Rules = []Rule{{Action: "proxy", Prefixes: []string{"10.0.2.0/24"}}}
	if _, err := Compile(c); !errors.Is(err, ErrDNSLoop) {
		t.Fatal(err)
	}
	c.DNS.Route = "proxy"
	p, err := Compile(c)
	if err != nil {
		t.Fatal(err)
	}
	servers, out, _, err := p.XrayDNS()
	if err != nil || len(servers) != 2 || servers[1]["address"] != "tcp://10.0.2.22:853" || out[1]["streamSettings"].(Object)["sockopt"].(Object)["dialerProxy"] != "upstream" {
		t.Fatal(servers, out, err)
	}
}
