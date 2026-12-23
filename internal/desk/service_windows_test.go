package desk

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net/url"
	"path/filepath"
	"testing"

	"zakopw/internal/policy"
	"zakopw/internal/profiles"
)

func TestCatalogRuleConnections(t *testing.T) {
	path := filepath.Join(t.TempDir(), "catalog.db")
	if err := profiles.Import(path, "main", []byte("socks5://203.0.113.8:1080#first")); err != nil {
		t.Fatal(err)
	}
	if err := profiles.Import(path, "other", []byte("socks5://203.0.113.9:1080#second")); err != nil {
		t.Fatal(err)
	}
	entries, err := profiles.List(path)
	if err != nil || len(entries) != 2 || !entries[0].Selected {
		t.Fatal("fixture", err)
	}
	id := entries[1].ID
	rules := []policy.Rule{
		{Action: "proxy", Domains: []string{"example"}, Connection: id},
		{Action: "proxy", Domains: []string{"//paused"}, Connection: id},
		{Action: "proxy", Domains: []string{"default"}},
	}
	check := func(mode string, advanced bool) *Activation {
		t.Helper()
		a, err := CatalogActivation(path, mode, rules, advanced)
		if err != nil || !a.ValidServers() || rules[0].Connection != id || rules[0].Action != "proxy" {
			t.Fatal("invalid activation or changed stored binding", err)
		}
		return a
	}
	checkMain := func() {
		t.Helper()
		main := check("selective", false)
		if len(main.Connections) != 0 || len(main.Rules) != 2 || main.Rules[0].Connection != "" || main.Rules[0].Action != "proxy" {
			t.Fatal("inactive binding affected main routing")
		}
	}
	checkMain()
	a := check("selective", true)
	if len(a.Rules) != 2 || len(a.Connections) != 1 || a.Connections[id].Host != entries[1].Host || a.Server.Host != entries[0].Host {
		t.Fatal("wrong rule snapshot")
	}
	if g := check("global", true); len(g.Rules)+len(g.Connections) != 0 {
		t.Fatal("rule profiles reached global mode")
	}
	if err := profiles.Select(path, id); err != nil {
		t.Fatal(err)
	}
	if same := check("selective", true); len(same.Connections) != 0 || same.Rules[0].Connection != "" {
		t.Fatal("duplicated main outbound")
	}
	if profiles.Select(path, entries[0].ID) != nil || profiles.Remove(path, "other") != nil {
		t.Fatal("remove")
	}
	checkMain()
	if missing := check("selective", true); missing.Rules[0].Action != "block" || missing.Rules[1].Action != "proxy" {
		t.Fatal("missing connection fell back to the default")
	}
}

// Exercise the real frame codecs in memory, without a pipe or a service.
func TestLargeBalancerFrame(t *testing.T) {
	const extra = `{"downloadSettings":{"address":"203.0.113.99","port":8443,"network":"xhttp","security":"tls","tlsSettings":{"serverName":"down.example","alpn":["h2"]},"xhttpSettings":{"path":"/download"}}}`
	nodes, err := profiles.Parse([]byte("vless://384e2db8-42b6-49ad-9a7c-542ef2d03152@203.0.113.8:443?security=tls&type=xhttp&extra=" + url.QueryEscape(extra)))
	if err != nil {
		t.Fatal(err)
	}
	p := &profiles.Pool{Expected: 1, Ping: profiles.PingConfig{
		Destination: "http://www.gstatic.com/generate_204", Connectivity: "https://www.google.com/generate_204",
		HTTPMethod: "GET", Sampling: 3, Interval: "10m", Timeout: "10s",
	}}
	for i := range profiles.MaxMembers {
		member := nodes[0]
		member.Label, member.ID, member.Port = "", "", uint16(10000+i)
		p.Members = append(p.Members, member)
	}
	a := &Activation{Server: profiles.Server{Scheme: "balancer", Pool: p}, Rules: []policy.Rule{}, Mode: "global"}
	data, err := encodeActivation(a)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, uint32(len(data))); err != nil {
		t.Fatal(err)
	}
	buf.Write(data)
	got, err := receiveActivation(&buf)
	if err != nil {
		t.Fatal(err)
	}
	pool := got.Server.Pool
	if pool == nil || pool.Ping != p.Ping || len(pool.Members) != profiles.MaxMembers {
		t.Fatal("incomplete group or probe settings")
	}
	for i, m := range pool.Members {
		if m != p.Members[i] {
			t.Fatal("changed member", i)
		}
	}
}

func TestServiceFrame(t *testing.T) {
	a := &Activation{Server: profiles.Server{Scheme: "socks5", Host: "203.0.113.8", Port: 1080}, Rules: []policy.Rule{}}
	data, e := encodeActivation(a)
	if e != nil {
		t.Fatal(e)
	}
	for _, test := range []struct {
		body []byte
		size int
		ok   bool
	}{
		{data, len(data), true}, {data, len(data) + 1, false}, {nil, maxActivation + 1, false}, {nil, 0, false},
		{append(data, '{', '}'), len(data) + 2, false},
		{[]byte(`{"outbound":"direct"}`), 21, false},
	} {
		var buf bytes.Buffer
		binary.Write(&buf, binary.LittleEndian, uint32(test.size))
		buf.Write(test.body)
		got, e := receiveActivation(&buf)
		if (e == nil) != test.ok || (test.ok && got.Server != a.Server) {
			t.Fatal(test.size, e)
		}
	}
}

func TestActivationModes(t *testing.T) {
	for _, test := range []struct {
		mode  string
		rules []policy.Rule
		valid bool
	}{
		{"", []policy.Rule{}, true},
		{"selective", []policy.Rule{{Action: "block"}}, true},
		{"global", []policy.Rule{}, true},
		{"global", []policy.Rule{{Action: "direct"}}, false},
		{"global", nil, false},
		{"unknown", []policy.Rule{}, false},
	} {
		a := &Activation{Mode: test.mode, Rules: test.rules, Server: profiles.Server{Scheme: "socks5", Host: "203.0.113.8", Port: 1080}}
		if _, err := encodeActivation(a); (err == nil) != test.valid {
			t.Fatal(test.mode, err)
		}
		data, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		if err = binary.Write(&b, binary.LittleEndian, uint32(len(data))); err != nil {
			t.Fatal(err)
		}
		b.Write(data)
		got, err := receiveActivation(&b)
		if (err == nil) != test.valid || (err == nil && got.Mode != a.Mode) {
			t.Fatal(test.mode, err)
		}
	}
}

func TestLANFrame(t *testing.T) {
	a := Activation{Server: profiles.Server{Scheme: "socks5", Host: "203.0.113.8", Port: 1080}, Rules: []policy.Rule{}}
	for _, test := range []struct {
		address string
		port    int
		valid   bool
	}{
		{"127.0.0.1", 10808, true}, {"172.24.16.1", 1024, true}, {"192.168.1.1", 65535, true},
		{"0.0.0.0", 10808, true}, {"::", 10808, false}, {"::ffff:10.0.0.1", 10808, false},
		{"example.org", 10808, false}, {"203.0.113.1", 10808, false}, {"172.31.254.1", 10808, false},
		{"10.0.0.1", 53, false}, {"10.0.0.1", 65536, false}, {"", 10808, false},
	} {
		a.LAN = policy.LANProxy{Enabled: true, Address: test.address, Port: test.port}
		if _, err := encodeActivation(&a); (err == nil) != test.valid {
			t.Fatal("send", test, err)
		}
		data, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		if err = binary.Write(&b, binary.LittleEndian, uint32(len(data))); err != nil {
			t.Fatal(err)
		}
		b.Write(data)
		got, err := receiveActivation(&b)
		if (err == nil) != test.valid || (err == nil && got.LAN != a.LAN) {
			t.Fatal("receive", test, err)
		}
	}
}

func TestDNSFrame(t *testing.T) {
	a := Activation{Server: profiles.Server{Scheme: "socks5", Host: "203.0.113.8", Port: 1080}, Rules: []policy.Rule{}, DNS: policy.DNSSettings{Protocol: "https", Provider: "google", Route: "proxy", Fallback: true}}
	for _, valid := range []bool{true, false} {
		if !valid {
			a.DNS.Provider = "example.org"
		}
		if _, err := encodeActivation(&a); (err == nil) != valid {
			t.Fatal(err)
		}
		data, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		if err = binary.Write(&b, binary.LittleEndian, uint32(len(data))); err != nil {
			t.Fatal(err)
		}
		b.Write(data)
		got, err := receiveActivation(&b)
		if (err == nil) != valid || valid && !got.DNS.Equal(a.DNS) {
			t.Fatal(err)
		}
	}
}
