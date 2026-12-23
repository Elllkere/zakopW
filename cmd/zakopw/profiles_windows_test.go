package main

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"zakopw/internal/policy"
	"zakopw/internal/profiles"
)

func TestClientProfiles(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "servers.db")
	file := filepath.Join(dir, "rules.json")
	const rules = `{"mode":"selective","resolver":"10.77.0.53","processes":[],"prefixes":["203.0.113.20"]}`
	if e := os.WriteFile(file, []byte(rules), 0600); e != nil {
		t.Fatal(e)
	}
	var output strings.Builder
	links := "trojan://not-public@203.0.113.2:443?sni=server.test#one\nsocks5://203.0.113.20:1080#two"
	if e := profileCommand([]string{db, "import", "sample"}, strings.NewReader(links), &output); e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	p, e := clientPlan(ctx, file, db)
	if e != nil || p.Server != netip.MustParseAddrPort("203.0.113.2:443") {
		t.Fatal(e)
	}
	if next, err := profilePlan(ctx, file, db, netip.MustParseAddr("10.0.3.3")); err != nil || next.Resolver.String() != "10.0.3.3" {
		t.Fatal("stale resolver after interface change", err)
	}
	if _, err := profilePlan(ctx, file, db, netip.MustParseAddr("203.0.113.20")); err == nil {
		t.Fatal("new DNS address would be routed through TUN")
	}
	b, _ := json.Marshal(p)
	if strings.Contains(string(b), "not-public") {
		t.Fatal("plan leaked credentials")
	}
	list, e := profiles.List(db)
	if e != nil {
		t.Fatal(e)
	}
	if e = profiles.Select(db, list[1].ID); e != nil {
		t.Fatal(e)
	}
	if _, e = clientPlan(ctx, file, db); e == nil {
		t.Fatal("accepted recursive capture of new server")
	}
	next, e := policy.ReadFor(file, p.Server, p.Proxy)
	if e != nil || next.Server != p.Server {
		t.Fatal("live edit changed active proxy", e)
	}
	cfg, err := next.XrayCore(53, true)
	if err != nil {
		t.Fatal(err)
	}
	out := cfg["outbounds"].([]policy.Object)[0]
	if out["protocol"] != "trojan" || out["settings"].(policy.Object)["password"] != "not-public" {
		t.Fatal("wrong session configuration")
	}
	raw, e := os.ReadFile(file)
	if e != nil || string(raw) != rules {
		t.Fatal("changed user rules")
	}
	cfgWithPin := policy.Config{
		Mode: "selective", Resolver: netip.MustParseAddr("10.77.0.53"), DomainSyntax: policy.DomainSyntax,
		Rules: []policy.Rule{{Action: "proxy", Connection: list[0].ID, Domains: []string{"example"}}},
	}
	raw, err = json.Marshal(cfgWithPin)
	if err != nil || os.WriteFile(file, raw, 0600) != nil {
		t.Fatal("rule fixture")
	}
	main, err := clientPlan(ctx, file, db)
	if err != nil || len(main.RuleProxies) != 0 || len(main.Rules) != 1 || main.Rules[0].Connection != "" || main.Server == p.Server {
		t.Fatal("advanced mode off must use only main", err)
	}
	cfgWithPin.AdvancedMode = true
	raw, err = json.Marshal(cfgWithPin)
	if err != nil || os.WriteFile(file, raw, 0600) != nil {
		t.Fatal("advanced rule fixture")
	}
	pinned, err := clientPlan(ctx, file, db)
	if err != nil || len(pinned.RuleProxies) != 1 || pinned.RuleProxies[0].Server != p.Server || pinned.Server == p.Server {
		t.Fatal("missing separate catalog connection", err)
	}
	b, _ = json.Marshal(pinned)
	if strings.Contains(string(b), "not-public") {
		t.Fatal("pinned credentials escaped the session")
	}
}
