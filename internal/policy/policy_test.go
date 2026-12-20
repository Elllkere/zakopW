package policy

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
)

func (p Plan) testCore(port int) Object {
	cfg, e := p.XrayCore(port, true)
	if e != nil {
		panic(e)
	}
	return cfg
}
func fixture() Config {
	return Config{Mode: "selective", Server: netip.MustParseAddrPort("10.77.0.10:1080"), Resolver: netip.MustParseAddr("10.77.0.53")}
}
func TestDNSNamespaces(t *testing.T) {
	c := fixture()
	c.Domains = []string{"Voice.example.TEST.", "*.games.example.test", ".cdn.example.test", "CDN.EXAMPLE.TEST", "*.cdn.example.test"}
	p, e := Compile(c)
	if e != nil {
		t.Fatal(e)
	}
	if !slices.Equal(p.DNSNamespaces(), []string{".cdn.example.test", ".games.example.test", "cdn.example.test", "voice.example.test"}) {
		t.Fatal(p.DNSNamespaces())
	}
	for port, core := range map[int]Object{15353: p.testCore(15353), 53: p.testCore(53)} {
		in := core["inbounds"].([]Object)
		if len(in) != 2 || in[0]["settings"].(Object)["autoSystemRoutingTable"] != nil || in[1]["listen"] != "127.0.0.1" || in[1]["port"] != port {
			t.Fatal(in)
		}
	}
}
func TestHybridProfile(t *testing.T) {
	c := fixture()
	c.Prefixes = []string{"203.0.113.20"}
	c.Domains = []string{"voice.example.test"}
	c.Process = "C:\\Users\\Пользователь\\App Data\\Discord.exe"
	p, e := Compile(c)
	if e != nil {
		t.Fatal(e)
	}
	tun := p.testCore(15353)["inbounds"].([]Object)[0]
	if tun["settings"].(Object)["autoOutboundsInterface"] != nil {
		t.Fatal("hybrid must follow Windows routes")
	}
	if len(p.Routes) != 3 || p.Routes.Contains(netip.MustParseAddr("203.0.113.21")) || tun["settings"].(Object)["autoSystemRoutingTable"] != nil || tun["protocol"] != "tun" {
		t.Fatalf("invalid hybrid plan %+v", p)
	}
	c.Mode = "global"
	c.Prefixes = nil
	c.Domains = nil
	if _, e = Compile(c); e == nil {
		t.Fatal("global accepted process")
	}
	c.Mode = "selective"
	for _, s := range []string{"app.exe", "C:\\*\\app.exe", "C:\\a\\..\\app.exe", "C:\\app.exe:alt.exe", "\\\\host\\app.exe", "C:\\app\\XrAy.exe", "C:\\zakopw.exe", "C:\\wfp-route.exe"} {
		c.Process = s
		if _, e = Compile(c); e == nil {
			t.Errorf("accepted %q", s)
		}
	}
}
func TestFailClosedCompilation(t *testing.T) {
	for _, s := range []string{"::/0", "0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1", "10.77.0.10", "10.77.0.53", "192.0.2.0/24", "::ffff:198.51.100.1", "127.0.0.1", "172.31.254.2", "fe80::a", "2001:2::1", "198.18.1.1", "10.1.0.1/24", "invalid", "224.0.0.1"} {
		c := fixture()
		c.Prefixes = []string{s}
		if _, e := Compile(c); e == nil {
			t.Errorf("accepted %s", s)
		}
	}
	for _, s := range []string{"*", "*.", "a..com", "foo/bar.test", "m*.example.net", "192.0.2.55"} {
		c := fixture()
		c.Domains = []string{s}
		if _, e := Compile(c); e == nil {
			t.Errorf("accepted %s", s)
		}
	}
	for _, key := range []string{"exclude", "protocol", "port", "auto_route"} {
		if _, e := Parse([]byte(fmt.Sprintf(`{"mode":"selective","server":"10.77.0.10:1080","resolver":"10.77.0.53","%s":[]}`, key))); e == nil {
			t.Errorf("ignored %s", key)
		}
	}
}
func TestNoFallback(t *testing.T) {
	c := fixture()
	p, e := Compile(c)
	if e != nil {
		t.Fatal(e)
	}
	check := func(p Plan, global bool) {
		tun := p.testCore(15353)["inbounds"].([]Object)[0]["settings"].(Object)
		if (tun["autoSystemRoutingTable"] != nil) != global || (tun["autoSystemWfpBlockLeak"] != nil) != global || (tun["dns"] != nil) != global {
			t.Fatal(tun)
		}
	}
	check(p, false)
	if len(p.Routes) != 0 || len(p.testCore(15353)["inbounds"].([]Object)) != 2 {
		t.Fatal("empty policy should capture nothing")
	}
	c.Mode = "global"
	g, e := Compile(c)
	if e != nil {
		t.Fatal(e)
	}
	check(g, true)
	c.Domains = []string{"a.test"}
	if _, e = Compile(c); e == nil {
		t.Fatal("global accepted rules")
	}
}
func TestRealCIDR(t *testing.T) {
	c := fixture()
	c.Prefixes = []string{"104.16.0.128/25", "104.16.0.0/13", "104.16.0.0/13", "2606:4700::/32", "104.16.0.2", "203.0.113.42"}
	p, e := Compile(c)
	if e != nil {
		t.Fatal(e)
	}
	if len(p.Routes) != 3 {
		t.Fatal(p.Routes)
	}
	for addr, want := range map[string]bool{"104.15.255.255": false, "104.16.0.0": true, "104.23.255.255": true, "104.24.0.0": false, "2606:4700::1": true, "2606:4701::": false, "203.0.113.42": true, "203.0.113.43": false, "198.18.0.2": false} {
		if p.Routes.Contains(netip.MustParseAddr(addr)) != want {
			t.Error(addr)
		}
	}
}
func large(n int) Prefixes {
	ps := make(Prefixes, n)
	for i := range ps {
		ps[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 0}), 25)
	}
	return ps
}
func TestNoWidening(t *testing.T) {
	ps := large(10000)
	slices.Reverse(ps)
	ps = Compact(ps)
	for _, p := range ps {
		b := p.Addr().As4()
		b[3] = 127
		if !ps.Contains(netip.AddrFrom4(b)) {
			t.Fatal(p)
		}
		b[3] = 128
		if ps.Contains(netip.AddrFrom4(b)) {
			t.Fatal(p)
		}
	}
}
func BenchmarkLookup(b *testing.B) {
	for _, n := range []int{1000, 10000} {
		ps := Compact(large(n))
		probes := []netip.Addr{ps[0].Addr(), ps[n-1].Addr().Next(), netip.MustParseAddr("10.0.0.200"), netip.MustParseAddr("203.0.113.1")}
		b.Run(fmt.Sprintf("binary-%d", n), func(b *testing.B) {
			i := 0
			for b.Loop() {
				ps.Contains(probes[i%4])
				i++
			}
		})
		b.Run(fmt.Sprintf("linear-%d", n), func(b *testing.B) {
			i := 0
			for b.Loop() {
				a := probes[i%4]
				for _, p := range ps {
					if p.Contains(a) {
						break
					}
				}
				i++
			}
		})
	}
}
