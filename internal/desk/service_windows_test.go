package desk

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net/url"
	"testing"

	"zakopw/internal/policy"
	"zakopw/internal/profiles"
)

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
