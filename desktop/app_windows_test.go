package main

import (
	"encoding/json"
	"net/netip"
	"os"
	"strings"
	"testing"

	"zakopw/internal/desk"
	"zakopw/internal/policy"
)

func TestLegacyDesktopRules(t *testing.T) {
	a := App{root: t.TempDir(), ctx: t.Context()}
	const old = `{"mode":"selective","resolver":"10.0.2.3","processes":["C:\\Test\\App.exe"],"domains":[".example.org"],"prefixes":["203.0.113.1"]}`
	path := desk.Rules(a.root)
	if e := os.WriteFile(path, []byte(old), 0600); e != nil {
		t.Fatal(e)
	}
	r, e := a.rules()
	if e != nil || len(r) != 1 || r[0].Action != "proxy" || len(r[0].Domains) != 1 || len(r[0].Processes) != 1 || len(r[0].Prefixes) != 1 {
		t.Fatal(r, e)
	}
	if b, _ := os.ReadFile(path); string(b) != old {
		t.Fatal("read changed legacy file")
	}
	if e = a.store(r); e != nil {
		t.Fatal(e)
	}
	if e = a.store(Rules{}); e != nil {
		t.Fatal(e)
	}
	p, e := policy.ReadFor(path, netip.MustParseAddrPort("10.0.2.2:443"), policy.Object{})
	if e != nil || !p.WFP() || p.Rules == nil || len(p.Routes) != 0 {
		t.Fatal(p, e)
	}
}
func TestDesktopStorage(t *testing.T) {
	a := App{root: t.TempDir(), ctx: t.Context()}
	r, e := a.rules()
	if e != nil || r == nil {
		t.Fatal(r, e)
	}
	if e = a.Catalog("import", "Test", "socks5://example:hidden-value@203.0.113.1:1080#Example"); e != nil {
		t.Fatal(e)
	}
	if e = a.Catalog("import", "Test", "socks5://203.0.113.2:1080#Replacement"); e == nil {
		t.Fatal("overwritten source")
	}
	list, e := a.entries()
	if e != nil || len(list) != 1 || !list[0].Selected {
		t.Fatal(e)
	}
	b, _ := json.Marshal(list)
	if strings.Contains(string(b), "hidden-value") {
		t.Fatal("credential exposed")
	}
	r = Rules{{Name: "Example", Action: "proxy", Domains: []string{".example.org"}, Processes: []string{}, Prefixes: []string{}}}
	if e = a.store(r); e != nil {
		t.Fatal(e)
	}
	file := desk.Rules(a.root)
	p, e := policy.ReadFor(file, netip.MustParseAddrPort("203.0.113.1:1080"), policy.Object{})
	if e != nil || !p.WFP() || len(p.Suffix) != 1 {
		t.Fatal("empty EXE list must keep WFP available", e)
	}
	r[0].Prefixes = []string{"203.0.113.0/24"}
	if a.store(r) == nil {
		t.Fatal("recursive capture accepted")
	}
	r[0].Prefixes = []string{}
	r[0].Processes = []string{"bad/path.exe"}
	if a.store(r) == nil {
		t.Fatal("unsafe process path")
	}
	r, e = a.rules()
	if e != nil || len(r[0].Processes) != 0 || len(r[0].Prefixes) != 0 {
		t.Fatal("invalid edit committed")
	}
	r[0].Processes = []string{"C:\\Apps\\Пример.exe"}
	if e = a.store(r); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(file); e != nil {
		t.Fatal(e)
	}
}
