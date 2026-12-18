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
	out := next.SystemDNSCore()["outbounds"].([]policy.Object)[0]
	if out["type"] != "trojan" || out["password"] != "not-public" {
		t.Fatal("wrong session configuration")
	}
	raw, e := os.ReadFile(file)
	if e != nil || string(raw) != rules {
		t.Fatal("changed user rules")
	}
}
