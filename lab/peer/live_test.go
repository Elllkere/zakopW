package main

import (
	dns "golang.org/x/net/dns/dnsmessage"
	"net/netip"
	"testing"
)

func TestOnlineDestinations(t *testing.T) {
	sites := sites{"example.com": netip.MustParseAddr("203.0.113.1")}
	for _, q := range []struct {
		name string
		n    int
	}{{"example.com.", 1}, {"other.example.com.", 0}} {
		m := dns.Message{Questions: []dns.Question{{Name: dns.MustNewName(q.name), Type: dns.TypeA, Class: dns.ClassINET}}}
		b, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		var resp dns.Message
		if err = resp.Unpack(sites.resolve(b)); err != nil || len(resp.Answers) != q.n {
			t.Fatal(q, err)
		}
	}
	for _, raw := range []string{"", "\x01\x7f\x00\x00\x01\x01\xbb", "\x03\x01a\x00\x50", "\x03\xffa"} {
		if h, _ := domain([]byte(raw)); h != "" {
			t.Errorf("accepted %x", raw)
		}
	}
	if h, n := domain([]byte("\x03\x0bexample.com\x01\xbb")); h != "example.com" || n != 15 {
		t.Fatal(h, n)
	}
}
