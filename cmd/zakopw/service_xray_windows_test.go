package main

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"testing"
	"zakopw/internal/layout"

	"zakopw/internal/desk"
	"zakopw/internal/policy"
	"zakopw/internal/profiles"
)

func TestDesktopServiceTransports(t *testing.T) {
	const base = "vless://384e2db8-42b6-49ad-9a7c-542ef2d03152@203.0.113.8:443?security=tls&sni=test.example&type="
	const mask = `{"tcp":[{"type":"fragment","settings":{"length":12,"delay":"1-3","packets":"tlshello"}}]}`
	for _, args := range []string{"xhttp&mode=auto&path=%2Fedge", "grpc&mode=multi&serviceName=Test", "tcp&fm=" + url.QueryEscape(mask), "ws&fm=" + url.QueryEscape(mask)} {
		servers, err := profiles.Parse([]byte(base + args))
		if err != nil {
			t.Fatal(err)
		}
		s := servers[0]
		s.Label = ""
		for _, mode := range []string{"selective", "global"} {
			a := &desk.Activation{Server: s, Mode: mode, Rules: []policy.Rule{}}
			p, err := servicePlanFor(t.Context(), a, netip.MustParseAddr("10.0.2.3"))
			if err != nil {
				t.Fatal(err)
			}
			cfg, argv, err := coreConfig(p)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(cfg)
			if err != nil || !bytes.Contains(raw, []byte(`"network":"`+s.Transport+`"`)) || bytes.Contains(raw, []byte(`"finalmask"`)) != (s.Transport == "tcp" || s.Transport == "ws") {
				t.Fatal("lost transport")
			}
			if core := os.Getenv("ZAKOPW_XRAY_VALIDATE"); core != "" {
				cmd := exec.Command(core, append([]string{"run", "-test"}, argv[1:]...)...)
				cmd.Stdin = bytes.NewReader(validationRoots(core, raw))
				if output, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("%s %s: %v %s", mode, s.Transport, err, output)
				}
			}
		}
	}
}

func TestDesktopServiceProtocols(t *testing.T) {
	for _, test := range []struct{ protocol, link string }{
		{"hysteria", "hy2://demo:pass@203.0.113.8:443?sni=example.org&obfs=salamander&obfs-password=test&alpn=h3"},
		{"hysteria", "hysteria2://demo@203.0.113.8:443?sni=example.org"},
		{"trojan", "trojan://demo@203.0.113.8:443?sni=example.org&type=ws&path=%2Fa&host=example.org&fp=chrome"},
		{"trojan", "trojan://demo@203.0.113.8:443?sni=example.org&alpn=h2"},
		{"shadowsocks", "ss://aes-128-gcm:demo@203.0.113.8:443"},
		{"shadowsocks", "ss://aes-256-gcm:demo@203.0.113.8:443"},
		{"shadowsocks", "ss://chacha20-ietf-poly1305:demo@203.0.113.8:443"},
		{"socks", "socks5://demo:pass@203.0.113.8:1080"},
		{"socks", "socks5://203.0.113.8:1080"},
	} {
		rows, err := profiles.Parse([]byte(test.link))
		if err != nil || len(rows) != 1 {
			t.Fatal(test.protocol, err)
		}
		s := rows[0]
		s.Label = ""
		for _, mode := range []string{"selective", "global"} {
			a := &desk.Activation{Server: s, Mode: mode, Rules: []policy.Rule{}}
			p, err := servicePlanFor(t.Context(), a, netip.MustParseAddr("10.0.2.3"))
			if err != nil {
				t.Fatal(test.protocol, err)
			}
			cfg, argv, err := coreConfig(p)
			if err != nil {
				t.Fatal(err)
			}
			out := cfg["outbounds"].([]policy.Object)[0]
			if out["protocol"] != test.protocol || out["tag"] != "upstream" {
				t.Fatal("wrong protocol")
			}
			settings := out["settings"].(policy.Object)
			if settings["address"] != s.Host || settings["port"] != s.Port {
				t.Fatal("unpinned endpoint")
			}
			switch test.protocol {
			case "hysteria", "trojan":
				stream := out["streamSettings"].(policy.Object)
				tls := stream["tlsSettings"].(policy.Object)
				if stream["security"] != "tls" || tls["serverName"] != s.SNI || tls["allowInsecure"] != nil {
					t.Fatal("TLS")
				}
				if test.protocol == "hysteria" {
					if stream["hysteriaSettings"].(policy.Object)["auth"] != s.Password || (stream["finalmask"] != nil) != (s.Obfs != "") {
						t.Fatal("hysteria settings")
					}
				} else if settings["password"] != s.Password || stream["network"] != s.Transport {
					t.Fatal("trojan settings")
				}
			case "socks":
				if s.User != "" && (settings["user"] != s.User || settings["pass"] != s.Password) {
					t.Fatal("socks settings")
				}
			case "shadowsocks":
				if settings["password"] != s.Password || settings["method"] != s.Method {
					t.Fatal("ss settings")
				}
			}
			if core := os.Getenv("ZAKOPW_XRAY_VALIDATE"); core != "" {
				raw, err := json.Marshal(cfg)
				if err != nil {
					t.Fatal(err)
				}
				cmd := exec.Command(core, append([]string{"run", "-test"}, argv[1:]...)...)
				cmd.Stdin = bytes.NewReader(validationRoots(core, raw))
				if output, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("%s %s: %v %s", mode, test.protocol, err, output)
				}
			}
		}
	}
}

func TestDesktopServiceTrial(t *testing.T) {
	if layout.XrayDesktop {
		for _, cmd := range [][]string{{"msi-service"}, {"lab-desktop"}, {"lab-client", "rules", "catalog"}, {"profiles", "file", "list"}, {"lab-service"}} {
			if trialCommand(cmd) {
				t.Fatal("wrong surface", cmd)
			}
		}
		for _, cmd := range [][]string{{"lab-service", "sid"}, {"lab-install-service", "sid"}, {"lab-remove-service", "sid"}, {"--dns-guard-patterns"}} {
			if !trialCommand(cmd) {
				t.Fatal(cmd)
			}
		}
	}
	dns := netip.MustParseAddr("10.0.2.3")
	a := &desk.Activation{Rules: []policy.Rule{}, Server: profiles.Server{Scheme: "unknown", Host: "203.0.113.8", Port: 1080}}
	if _, err := servicePlanFor(t.Context(), a, dns); err == nil {
		t.Fatal("unexpected fallback")
	}
	for _, mode := range []string{"selective", "global"} {
		for _, transport := range []string{"tcp", "ws"} {
			a.Mode = mode
			a.Server = serviceFixture()
			a.Server.Transport = transport
			if transport == "ws" {
				a.Server.Path = "/test"
			}
			p, err := servicePlanFor(t.Context(), a, dns)
			if err != nil {
				t.Fatal(err)
			}
			cfg, _, err := coreConfig(p)
			if err != nil {
				t.Fatal(err)
			}
			out := cfg["outbounds"].([]policy.Object)[0]
			if out["protocol"] != "vless" || out["tag"] != "upstream" || out["streamSettings"].(policy.Object)["network"] != transport {
				t.Fatal("wrong runtime")
			}
		}
	}
	a.Server.Label = "unexpected"
	if _, err := servicePlanFor(t.Context(), a, dns); err == nil {
		t.Fatal("unvalidated service metadata")
	}
}

func TestDesktopBalance(t *testing.T) {
	links := []string{
		"vless://384e2db8-42b6-49ad-9a7c-542ef2d03152@203.0.113.8:443?security=tls&sni=test.example&type=xhttp&mode=auto&extra=" + url.QueryEscape(`{"xPaddingBytes":"100-1000","xmux":{"maxConcurrency":"4-8"},"downloadSettings":{"address":"203.0.113.99","port":8443,"network":"xhttp","security":"tls","tlsSettings":{"serverName":"down.example","alpn":["h2"]},"xhttpSettings":{"path":"/download","host":"down.example","extra":{"xmux":{"maxConcurrency":"2-4"}}}}}`),
		"hy2://demo@203.0.113.9:443?sni=example.org&fm=" + url.QueryEscape(`{"quicParams":{"congestion":"bbr","maxIdleTimeout":30}}`),
		"trojan://demo@203.0.113.10:443?sni=example.org&fp=qq",
	}
	s := profiles.Server{Scheme: "balancer", Pool: &profiles.Pool{Ping: profiles.PingConfig{Destination: "http://www.gstatic.com/generate_204", Connectivity: "https://www.google.com/generate_204", HTTPMethod: "GET", Interval: "10m", Timeout: "10s", Sampling: 3}, Expected: 1, Tolerance: 1, MaxRTT: "2s", Baselines: []string{"100ms"}}}
	for _, line := range links {
		rows, e := profiles.Parse([]byte(line))
		if e != nil {
			t.Fatal(e)
		}
		m := rows[0]
		m.Label = ""
		s.Pool.Members = append(s.Pool.Members, m)
	}
	for _, mode := range []string{"selective", "global"} {
		a := &desk.Activation{Server: s, Mode: mode, Rules: []policy.Rule{}}
		p, e := servicePlanFor(t.Context(), a, netip.MustParseAddr("10.0.2.3"))
		if e != nil {
			t.Fatal(e)
		}
		cfg, argv, e := coreConfig(p)
		if e != nil {
			t.Fatal(e)
		}
		if len(p.Downloads) != 1 || p.Downloads[0] != netip.MustParseAddrPort("203.0.113.99:8443") {
			t.Fatal("download endpoint missing from the plan")
		}
		obs := cfg["burstObservatory"].(policy.Object)
		ping := obs["pingConfig"].(policy.Object)
		if ping["httpMethod"] != "GET" || ping["sampling"] != 3 || ping["interval"] != "10m" ||
			ping["timeout"] != "10s" || ping["destination"] != "http://www.gstatic.com/generate_204" ||
			ping["connectivity"] != "https://www.google.com/generate_204" {
			t.Fatal("unexpected observatory settings")
		}
		raw, _ := json.Marshal(cfg)
		for _, key := range []string{"downloadSettings", "203.0.113.99", "leastLoad", "balance-in", "pool-reject", "node-0", "node-1", "node-2", "quicParams", "xPaddingBytes"} {
			if !bytes.Contains(raw, []byte(key)) {
				t.Fatal(key)
			}
		}
		if cfg["outbounds"].([]policy.Object)[0]["protocol"] != "blackhole" {
			t.Fatal("unsafe fallback")
		}
		if core := os.Getenv("ZAKOPW_XRAY_VALIDATE"); core != "" {
			cmd := exec.Command(core, append([]string{"run", "-test"}, argv[1:]...)...)
			cmd.Stdin = bytes.NewReader(validationRoots(core, raw))
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%s: %v %s", mode, err, output)
			}
		}
	}
}
