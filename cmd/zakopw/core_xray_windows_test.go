package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"zakopw/internal/layout"
	"zakopw/internal/policy"
	"zakopw/internal/profiles"
)

// Validate against the same CA bundle that ships alongside the tested core.
func validationRoots(core string, raw []byte) []byte {
	from, _ := json.Marshal(layout.XrayRoots())
	to, _ := json.Marshal(filepath.Join(filepath.Dir(core), "roots.pem"))
	return bytes.ReplaceAll(raw, from, to)
}

func TestValidationRoots(t *testing.T) {
	raw, _ := json.Marshal(map[string]string{"certificateFile": layout.XrayRoots(), "other": "fixture.pem"})
	var got map[string]string
	if err := json.Unmarshal(validationRoots(`D:\Portable build\bin\xray.exe`, raw), &got); err != nil {
		t.Fatal(err)
	}
	if got["certificateFile"] != `D:\Portable build\bin\roots.pem` || got["other"] != "fixture.pem" {
		t.Fatal("expected the packaged CA bundle next to Xray")
	}
}

func TestSelectiveLoopbackDNS(t *testing.T) {
	if !trialOrdered {
		t.Skip("ordered rules require the rules build")
	}
	for _, tc := range []struct {
		name     string
		dns      policy.DNSSettings
		domains  []string
		listener bool
	}{
		{"auto", policy.DNSSettings{}, nil, false},
		{"system", policy.DNSSettings{Protocol: "system"}, nil, false},
		{"manual", policy.DNSSettings{Protocol: "https", Provider: "google", Route: "direct"}, nil, true},
		{"domain", policy.DNSSettings{}, []string{"domain:example.test"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := policy.Compile(policy.Config{
				Mode: "selective", Server: netip.MustParseAddrPort("203.0.113.1:1080"),
				Resolver: netip.MustParseAddr("10.0.2.3"), DNS: tc.dns,
				Rules: []policy.Rule{{Action: "proxy", Processes: []string{"player.exe"},
					ProcessBypass: []string{"domain:except.test"}, Domains: tc.domains}},
			})
			if err != nil {
				t.Fatal(err)
			}
			p, err = p.LiveDNS()
			if err != nil {
				t.Fatal(err)
			}
			cfg, _, err := coreConfig(p)
			if err != nil {
				t.Fatal(err)
			}
			in := cfg["inbounds"].([]policy.Object)
			if tc.listener {
				if len(in) != 2 || in[1]["listen"] != "127.0.0.1" || in[1]["port"] != 53 {
					t.Fatal("missing local DNS listener")
				}
			} else if len(in) != 1 || in[0]["tag"] != "capture" {
				t.Fatal("unexpected local DNS listener")
			}
			rows := cfg["routing"].(policy.Object)["rules"].([]policy.Object)
			for _, row := range rows {
				tags, _ := row["inboundTag"].([]string)
				if len(tags) == 0 || !tc.listener && slices.Contains(tags, "lab-dns") {
					t.Fatal("unscoped or stale DNS route", row)
				}
			}
			if cfg["fakedns"] == nil || !slices.Contains(p.ProcessNames, "player.exe") {
				t.Fatal("lost cached FakeIP support or process capture")
			}
			if core := os.Getenv("ZAKOPW_XRAY_VALIDATE"); core != "" {
				raw, err := json.Marshal(cfg)
				if err != nil {
					t.Fatal(err)
				}
				cmd := exec.Command(core, "run", "-test", "-config", "stdin:", "-format", "json")
				cmd.Stdin = bytes.NewReader(validationRoots(core, raw))
				if output, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("%v %s", err, output)
				}
			}
		})
	}
}

func TestTrialOrdered(t *testing.T) {
	const link = "vless://384e2db8-42b6-49ad-9a7c-542ef2d03152@test.example:443?security=tls&encryption=none&type=tcp"
	v, err := profiles.ParseTrialVLESS(link)
	if err != nil {
		t.Fatal(err)
	}
	ep := netip.MustParseAddrPort("203.0.113.1:443")
	c := policy.Config{Mode: "selective", DomainSyntax: policy.DomainSyntax, Rules: []policy.Rule{
		{Action: "direct", Prefixes: []string{"1.1.1.1"}},
		{Action: "block", Processes: []string{"Mixed.exe"}, Domains: []string{"*.example.org", "domain:example.net", "starts:abc.", "ends:.org", "cloud", "full:site.com"}, Prefixes: []string{"9.9.9.0/24"}},
		{Action: "proxy", Processes: []string{"C:\\Lab\\selected.exe"}, Domains: []string{"equal:login.example.net"}},
	}}
	p, err := c.CompileFor(ep, v.XrayOutbound(ep), netip.MustParseAddr("10.0.2.3"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, argv, err := coreConfig(p)
	if !trialOrdered {
		if err == nil {
			t.Fatal("stock trial accepted ordered rules")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	routing := cfg["routing"].(policy.Object)
	rows := routing["rules"].([]policy.Object)
	if len(rows) != 9 || routing["domainStrategy"] != "IPOnDemand" || rows[0]["outboundTag"] != "dns-out" || rows[1]["outboundTag"] != "direct" {
		t.Fatal(routing)
	}
	for i, tag := range []string{"bypass", "reject", "reject", "reject", "upstream", "upstream", "reject"} {
		row := rows[i+2]
		if row["outboundTag"] != tag || !slices.Equal(row["inboundTag"].([]string), []string{"capture"}) || (i < 6 && len(row) != 4) {
			t.Fatal(row)
		}
	}
	want := []string{"full:site.com", "domain:example.net", "regexp:^.+[.]example\\.org$", "keyword:cloud", "regexp:^abc\\.", "regexp:\\.org$"}
	if !slices.Equal(rows[4]["domain"].([]string), want) {
		t.Fatal(rows[4])
	}
	settings := cfg["dns"].(policy.Object)
	if settings["enableParallelQuery"] != false || settings["disableFallbackIfMatch"] != false {
		t.Fatal("direct and IP rules need a real resolver after FakeDNS")
	}
	tun := cfg["inbounds"].([]policy.Object)[0]["settings"].(policy.Object)
	if tun["autoOutboundsInterface"] != "auto" || tun["autoSystemRoutingTable"] != nil {
		t.Fatal("direct egress must avoid the TUN without changing selective routes")
	}
	dns := settings["servers"].([]policy.Object)[0]["domains"].([]string)
	for _, name := range want {
		if !slices.Contains(dns, name) {
			t.Fatal(name)
		}
	}
	if core := os.Getenv("ZAKOPW_XRAY_VALIDATE"); core != "" {
		raw, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(core, append([]string{"run", "-test"}, argv[1:]...)...)
		cmd.Stdin = bytes.NewReader(raw)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, output)
		}
	}
}

func TestTrialConfig(t *testing.T) {
	const testLink = "vless://384e2db8-42b6-49ad-9a7c-542ef2d03152@test.example:443?security=tls&encryption=none&"
	const mask = `{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","lengths":["10-20"],"delays":["10-20"]}}]}`
	for _, bad := range []string{"type=grpc&insecure=1", "type=grpc&serviceName=a&serviceName=b", "type=xhttp&extra=unknown", "type=ws&fm=bad", "type=xhttp&flow=xtls-rprx-vision", "type=grpc&mode=other", "type=tcp&fm=" + url.QueryEscape(`{"udp":[]}`)} {
		if _, e := profiles.ParseTrialVLESS(testLink + bad); e == nil {
			t.Error("accepted unsupported parameters")
		}
	}
	for _, args := range []string{"type=xhttp&mode=auto&path=%2Fa&host=test.example", "type=grpc&serviceName=test&mode=gun", "type=tcp&fm=" + url.QueryEscape(mask), "type=ws&fm=" + base64.RawURLEncoding.EncodeToString([]byte(mask))} {
		v, e := profiles.ParseTrialVLESS(testLink + args)
		if e != nil {
			t.Fatal(e)
		}
		ep := netip.MustParseAddrPort("203.0.113.1:443")
		proxy := v.XrayOutbound(ep)
		stream := proxy["streamSettings"].(policy.Object)
		if v.Network == "ws" || v.Network == "tcp" {
			if string(stream["finalmask"].(json.RawMessage)) != mask {
				t.Fatal("mask changed")
			}
		} else if stream[v.Network+"Settings"] == nil {
			t.Fatal("missing transport")
		}
		for _, mode := range []string{"global", "selective"} {
			p := policy.Plan{Proxy: proxy, Config: policy.Config{Mode: mode, Resolver: netip.MustParseAddr("10.0.2.3")}, IPv4OnlyUplink: true}
			cfg, argv, err := coreConfig(p)
			if err != nil {
				t.Fatal(err)
			}
			tun := cfg["inbounds"].([]policy.Object)[0]
			opts := tun["settings"].(policy.Object)
			wantAdapter := "zakopW-Lab"
			if layout.Portable {
				wantAdapter = "zakopW"
			}
			if opts["name"] != wantAdapter || policy.Adapter != wantAdapter {
				t.Fatalf("%s: TUN name %v, route lookup %q, want %q", mode, opts["name"], policy.Adapter, wantAdapter)
			}
			if (opts["autoSystemRoutingTable"] != nil) != (mode == "global") || (opts["autoSystemWfpBlockLeak"] != nil) != (mode == "global") {
				t.Fatal("wrong routing scope")
			}
			excluded := tun["sniffing"].(policy.Object)["ipsExcluded"].([]string)
			if mode == "global" && (cfg["fakedns"] != nil || slices.Contains(tun["sniffing"].(policy.Object)["destOverride"].([]string), "fakedns") != trialOrdered) {
				t.Fatal("Global must restore router names without assigning local FakeIP")
			}
			for addr, want := range map[string]bool{"198.17.255.255": true, "198.18.0.1": false, "198.19.255.254": false, "198.20.0.0": true, "192.0.2.10": mode == "global", "2001:2::1": mode == "global", "2001:db8::1": true} {
				if slices.ContainsFunc(excluded, func(s string) bool { return netip.MustParsePrefix(s).Contains(netip.MustParseAddr(addr)) }) != want {
					t.Fatal("wrong sniffing scope", addr)
				}
			}
			raw, e := json.Marshal(cfg)
			if e != nil || bytes.Contains(raw, []byte("socks")) || cfg["experimental"] != nil {
				t.Fatal("unexpected bridge")
			}
			if core := os.Getenv("ZAKOPW_XRAY_VALIDATE"); core != "" {
				if mode == "global" {
					tls := cfg["outbounds"].([]policy.Object)[2]["streamSettings"].(policy.Object)
					if tls["security"] != "tls" || tls["sockopt"].(policy.Object)["dialerProxy"] != "upstream" {
						t.Fatal("unprotected DoH")
					}
				}
				cmd := exec.Command(core, append([]string{"run", "-test"}, argv[1:]...)...)
				cmd.Stdin = bytes.NewReader(validationRoots(core, raw))
				if output, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("fixture %s %s: %v %s", mode, v.Network, err, output)
				}
			}
		}
	}
}
