package desk

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"testing"
	"zakopw/internal/policy"
	"zakopw/internal/profiles"
)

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
