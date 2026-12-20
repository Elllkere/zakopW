package policy

import (
	"slices"
	"testing"
)

func TestApplicationList(t *testing.T) {
	c := fixture()
	a, b := "C:\\Lab\\one.exe", "C:\\Apps\\Два файла\\two.exe"
	c.Processes = []string{a, b}
	p, e := Compile(c)
	if e != nil || !p.WFP() || !slices.Equal(p.Apps(), c.Processes) {
		t.Fatal(p, e)
	}
	if p.testCore(53)["inbounds"].([]Object)[0]["protocol"] != "tun" {
		t.Fatal("missing TUN")
	}
	for _, apps := range [][]string{{a, "c:\\lab\\ONE.EXE"}, {a, "C:\\app\\XrAy.Exe"}, {""}, {a, "C:\\b\r\n.exe"}, make([]string, 33)} {
		c.Processes = apps
		if _, e := Compile(c); e == nil {
			t.Fatalf("accepted %q", apps)
		}
	}
	c.Process = a
	c.Processes = []string{b}
	if _, e := Compile(c); e == nil {
		t.Fatal("ambiguous profile")
	}
	c.Processes = nil
	p, e = Compile(c)
	if e != nil || !slices.Equal(p.Apps(), []string{a}) {
		t.Fatal(p, e)
	}
}
func TestLiveEmpty(t *testing.T) {
	c := fixture()
	c.Processes = []string{}
	p, e := Compile(c)
	if e != nil || !p.WFP() {
		t.Fatal(p, e)
	}
	p, e = p.LiveDNS()
	if e != nil || len(p.Routes) != 2 || len(p.Apps()) != 0 || len(p.DNSNamespaces()) != 0 {
		t.Fatal(p, e)
	}
	first := p.DomainMarker()
	c.Domains = []string{"*.games.example.test"}
	p, e = Compile(c)
	if e != nil {
		t.Fatal(e)
	}
	set, second := p.XrayDomains(), p.DomainMarker()
	if first == second || !slices.Equal(set, []string{`regexp:^.+[.]games\.example\.test$`}) {
		t.Fatal(set)
	}
}
