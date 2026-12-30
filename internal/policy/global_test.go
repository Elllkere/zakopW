package policy

import (
	"slices"
	"testing"
)

func TestGlobalDomainListReplacement(t *testing.T) {
	stored := GlobalBypass{Rules: []Rule{{Action: "direct", Domains: []string{".custom.example"}}}}
	for _, list := range [][]string{{".old.example", ".keep.example"}, {".keep.example", ".new.example"}, {}} {
		g, err := stored.WithRussiaDomains(list)
		if err != nil {
			t.Fatal(err)
		}
		rows := g.Active().routes()
		if len(rows) == 0 || rows[len(rows)-1]["domain"].([]string)[0] != "domain:custom.example" {
			t.Fatal("custom rule lost")
		}
		if len(list) == 0 {
			if len(rows) != 1 {
				t.Fatal("stale built-in domains")
			}
		} else if len(rows) != 2 || !slices.Equal(rows[0]["domain"].([]string), (Rule{Domains: list}).xrayDomains()) {
			t.Fatal("stale or merged list", rows)
		}
		g.RussiaDisabled = true
		if len(g.routes()) != 1 {
			t.Fatal("update re-enabled disabled rule")
		}
	}
	if _, err := stored.WithRussiaDomains([]string{"keyword:example"}); err == nil {
		t.Fatal("accepted non-domain expression")
	}
}

func TestGlobalBypass(t *testing.T) {
	c := fixture()
	c.Mode = "global"
	c.GlobalBypass.Rules = []Rule{
		{Action: "direct", Disabled: true, Domains: []string{"ignored"}},
		{Action: "direct", Domains: []string{"domain:example.org", "//paused"}, Prefixes: []string{"203.0.113.1"}, Processes: []string{"Example.exe"}},
	}
	p, err := Compile(c)
	if err != nil || p.WFP() || len(p.Routes) != 0 || p.Rules != nil {
		t.Fatal("capture changed", err)
	}
	rows := p.testCore(53)["routing"].(Object)["rules"].([]Object)
	if rows[0]["outboundTag"] != "dns-out" {
		t.Fatal("lost DNS priority")
	}
	var direct []Object
	for _, row := range rows {
		if row["outboundTag"] == "global-direct" {
			if row["inboundTag"].([]string)[0] != "capture" {
				t.Fatal("unexpected inbound")
			}
			direct = append(direct, row)
		}
	}
	if len(direct) != 4 || direct[1]["process"] == nil || direct[2]["domain"].([]string)[0] != "domain:example.org" || direct[3]["ip"] == nil {
		t.Fatal(direct)
	}
	want := []string{"domain:max.ru", "domain:oneme.ru", "domain:gosuslugi.ru", "domain:okcdn.ru", "domain:vk.ru", "domain:vk.com", "domain:mail.ru"}
	if got := direct[0]["domain"].([]string); !slices.Equal(got, want) {
		t.Fatal(got)
	}
	c.GlobalBypass.RussiaDisabled = true
	if len(c.GlobalBypass.routes()) != 3 {
		t.Error("toggle affected custom rules")
	}
	c.GlobalBypass.Rules[1].Action = "proxy"
	if _, err := Compile(c); err == nil {
		t.Error("accepted a proxy action")
	}
	c.Mode = "selective"
	p, err = Compile(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range p.testCore(53)["routing"].(Object)["rules"].([]Object) {
		if row["outboundTag"] == "global-direct" {
			t.Fatal("Global affected Selective")
		}
	}
}
