package main

import (
	"context"
	"golang.org/x/sys/windows/svc"
	"net/netip"
	"slices"
	"testing"
	"time"
	"zakopw/internal/desk"
	"zakopw/internal/policy"
	"zakopw/internal/profiles"
)

func TestNetworkServiceTransitions(t *testing.T) {
	for _, cmd := range []svc.Cmd{svc.Stop, svc.Shutdown} {
		req := make(chan svc.ChangeRequest, 2)
		changes := make(chan svc.Status, 10)
		cleaned := make(chan struct{})
		done := make(chan bool, 1)
		go func() {
			specific, code := serviceLoop(req, changes, func(ctx context.Context, ready chan struct{}) error {
				close(ready)
				<-ctx.Done()
				close(cleaned)
				return nil
			})
			done <- !specific && code == 0
		}()
		for _, st := range []svc.State{svc.StartPending, svc.Running, svc.StopPending} {
			select {
			case got := <-changes:
				if got.State != st {
					t.Fatal(got.State)
				}
				if st == svc.Running {
					req <- svc.ChangeRequest{Cmd: cmd}
				}
			case <-time.After(2 * time.Second):
				t.Fatal("missing service status")
			}
		}
		select {
		case ok := <-done:
			if !ok {
				t.Fatal("stop failed")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("hang")
		}
		select {
		case <-cleaned:
		default:
			t.Fatal("premature service exit")
		}
	}
}
func serviceFixture() profiles.Server {
	return profiles.Server{Scheme: "vless", Host: "203.0.113.8", Port: 443, Transport: "tcp", SNI: "example.org", User: "384e2db8-42b6-49ad-9a7c-542ef2d03152"}
}

func TestServiceActivation(t *testing.T) {
	a := desk.Activation{Server: serviceFixture(), Rules: []policy.Rule{{Action: "proxy", Domains: []string{"discord", "dis.gd"}}}}
	p, e := servicePlanFor(t.Context(), &a, netip.MustParseAddr("10.0.3.3"))
	if e != nil || p.Mode != "selective" || p.Resolver.String() != "10.0.3.3" || !p.WFP() || len(p.Keywords) != 2 {
		t.Fatal(e)
	}
	if _, err := servicePlanFor(t.Context(), &a, netip.Addr{}); err == nil {
		t.Fatal("missing DNS accepted")
	}
	a.Rules[0].Action = "invalid"
	if _, e = servicePlanFor(t.Context(), &a, netip.MustParseAddr("10.0.3.3")); e == nil {
		t.Fatal("unvalidated rule")
	}
	a.Server.Scheme = "direct"
	if a.Server.ValidForService() {
		t.Fatal("unexpected outbound type")
	}
}

func TestRuleConnections(t *testing.T) {
	const id = "0123456789abcdef01234567"
	dns := netip.MustParseAddr("10.0.2.3")
	target := profiles.Server{Scheme: "socks5", Host: "203.0.113.9", Port: 1080}
	a := desk.Activation{
		Server: serviceFixture(), Connections: map[string]profiles.Server{id: target},
		Rules: []policy.Rule{
			{Action: "direct", Domains: []string{"equal:safe.example.org"}},
			{Action: "proxy", Connection: id, Processes: []string{"app.exe"}, Prefixes: []string{"203.0.113.40"}},
			{Action: "proxy", Domains: []string{"domain:example.org"}},
			{Action: "proxy", Connection: id, Domains: []string{"domain:other.org"}},
		},
	}
	p, err := servicePlanFor(t.Context(), &a, dns)
	if err != nil || len(p.RuleProxies) != 1 {
		t.Fatal("expected one additional outbound", err)
	}
	rows, resolve, _ := p.XrayRules()
	if !resolve || len(rows) != 5 {
		t.Fatal("rule IP resolution or count")
	}
	for i, tag := range []string{"bypass", "upstream-0", "upstream-0", "upstream", "upstream-0"} {
		if rows[i]["outboundTag"] != tag {
			t.Fatal("incorrect outbound", i)
		}
	}
	core, err := p.XrayCore(53, true)
	if err != nil {
		t.Fatal(err)
	}
	out := core["outbounds"].([]policy.Object)
	node := out[len(out)-1]
	if node["tag"] != "upstream-0" || node["protocol"] != "socks" || node["settings"].(policy.Object)["address"] != target.Host {
		t.Fatal("wrong pinned endpoint")
	}
	a.Rules[1].Prefixes = []string{target.Host}
	if _, err := servicePlanFor(t.Context(), &a, dns); err == nil {
		t.Fatal("allowed recursive capture of a pinned endpoint")
	}
	a.Rules[1].Prefixes = nil
	delete(a.Connections, id)
	if _, err := servicePlanFor(t.Context(), &a, dns); err == nil {
		t.Fatal("accepted incomplete activation")
	}
	a.Connections[id] = profiles.Server{Scheme: "freedom"}
	if _, err := servicePlanFor(t.Context(), &a, dns); err == nil {
		t.Fatal("accepted invalid extra outbound")
	}
}

func TestIndependentRulePools(t *testing.T) {
	const id = "0123456789abcdef01234567"
	pool := func(host string) profiles.Server {
		return profiles.Server{Scheme: "balancer", Pool: &profiles.Pool{Members: []profiles.Server{
			{Scheme: "socks5", Host: host, Port: 1080},
		}}}
	}
	a := desk.Activation{
		Server: pool("203.0.113.8"), Connections: map[string]profiles.Server{id: pool("203.0.113.9")},
		Rules: []policy.Rule{{Action: "proxy", Connection: id, Domains: []string{"example"}}},
	}
	p, err := servicePlanFor(t.Context(), &a, netip.MustParseAddr("10.0.2.3"))
	if err != nil {
		t.Fatal(err)
	}
	core, err := p.XrayCore(53, true)
	if err != nil {
		t.Fatal(err)
	}
	routing := core["routing"].(policy.Object)
	pools := routing["balancers"].([]policy.Object)
	for i, prefix := range []string{"node-", "rule-0-node-"} {
		if pools[i]["selector"].([]string)[0] != prefix || pools[i]["fallbackTag"] != "pool-reject" {
			t.Fatal("pool selector or fallback")
		}
	}
	rows := routing["rules"].([]policy.Object)
	if rows[0]["balancerTag"] != "pool-0" || rows[1]["balancerTag"] != "pool" || rows[len(rows)-1]["outboundTag"] != "upstream" {
		t.Fatal("separate pool routes")
	}
}

func TestLANActivation(t *testing.T) {
	for _, mode := range []string{"selective", "global"} {
		for _, address := range []string{"0.0.0.0", "127.0.0.1", "10.0.2.15"} {
			lan := policy.LANProxy{Enabled: true, Address: address, Port: 10808}
			a := desk.Activation{LAN: lan, Mode: mode, Server: serviceFixture(), Rules: []policy.Rule{}}
			if mode == "selective" {
				a.Rules = append(a.Rules, policy.Rule{Action: "direct", Domains: []string{"example.org"}})
			}
			p, err := servicePlanFor(t.Context(), &a, netip.MustParseAddr("10.0.2.3"))
			if err != nil {
				t.Fatal(err)
			}
			core, err := p.XrayCore(53, true)
			if err != nil {
				t.Fatal(err)
			}
			in := core["inbounds"].([]policy.Object)
			last := in[len(in)-1]
			if last["listen"] != address || last["port"] != lan.Port || last["protocol"] != "socks" ||
				last["tag"] != "lan" || last["settings"].(policy.Object)["udp"] != false {
				t.Fatal("wrong listener")
			}
			rows := core["routing"].(policy.Object)["rules"].([]policy.Object)
			sources := []string{"127.0.0.1/32"}
			if address != "127.0.0.1" {
				sources = append(sources, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
			}
			if !slices.Equal(rows[0]["sourceIP"].([]string), sources) ||
				rows[0]["outboundTag"] != "upstream" || rows[1]["outboundTag"] != "lan-reject" ||
				rows[0]["inboundTag"].([]string)[0] != "lan" || rows[1]["inboundTag"].([]string)[0] != "lan" {
				t.Fatal("LAN access rules")
			}
		}
	}
}

func TestGlobalActivation(t *testing.T) {
	a := desk.Activation{Mode: "global", Server: serviceFixture(), Rules: []policy.Rule{}}
	dns := netip.MustParseAddr("10.0.2.3")
	p, err := servicePlanFor(t.Context(), &a, dns)
	if err != nil || p.Mode != "global" || p.WFP() || p.Rules != nil || len(p.Routes) != 0 {
		t.Fatal(p, err)
	}
	core, err := p.XrayCore(53, true)
	if err != nil {
		t.Fatal(err)
	}
	in := core["inbounds"].([]policy.Object)
	if len(in) != 1 || in[0]["settings"].(policy.Object)["autoSystemWfpBlockLeak"] == nil || in[0]["settings"].(policy.Object)["autoSystemRoutingTable"] == nil {
		t.Fatal(in)
	}
	res := core["dns"].(policy.Object)["servers"].([]policy.Object)
	if len(res) != 1 || res[0]["address"] != "h2c://dns.google:443/dns-query" || core["outbounds"].([]policy.Object)[2]["streamSettings"].(policy.Object)["sockopt"].(policy.Object)["dialerProxy"] != "upstream" {
		t.Fatal(res)
	}
	a.Rules = []policy.Rule{{Action: "direct", Domains: []string{"example.org"}}}
	if _, err = servicePlanFor(t.Context(), &a, dns); err == nil {
		t.Fatal("mixed mode accepted")
	}
	a.Mode = "invalid"
	if _, err = servicePlanFor(t.Context(), &a, dns); err == nil {
		t.Fatal("unknown mode accepted")
	}
}
