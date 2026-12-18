package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"log"
	"net"
	"net/netip"
	"strings"

	dns "golang.org/x/net/dns/dnsmessage"
)

const marker = "zakopw-probe/1"

func validEcho(b []byte) bool {
	return string(b) == marker || (len(b) == len(marker) && b[0] == 'z' && b[1] == 'w')
}

func echo(c net.Conn) {
	b := make([]byte, len(marker))
	for {
		if _, e := io.ReadFull(c, b); e != nil || !validEcho(b) {
			return
		}
		if _, e := c.Write(b); e != nil {
			return
		}
	}
}
func dnsReply(b []byte) []byte {
	var q dns.Message
	if q.Unpack(b) != nil || q.Response || len(q.Questions) != 1 {
		return nil
	}
	x := q.Questions[0]
	m := dns.Message{Header: dns.Header{ID: q.ID, Response: true, Authoritative: true, RecursionDesired: q.RecursionDesired}, Questions: q.Questions}
	suffix := byte(21)
	perfName := perfTLS != nil && strings.HasSuffix(strings.ToLower(x.Name.String()), ".perf.test.")
	switch strings.ToLower(x.Name.String()) {
	case "mixed.example.test.":
		edge := dns.MustNewName("edge.example.test.")
		m.Answers = append(m.Answers, dns.Resource{Header: dns.ResourceHeader{Name: x.Name, Class: dns.ClassINET, Type: dns.TypeCNAME, TTL: 30}, Body: &dns.CNAMEResource{CNAME: edge}})
		for _, n := range []byte{20, 21} {
			r := dns.Resource{Header: dns.ResourceHeader{Name: edge, Class: dns.ClassINET, Type: x.Type, TTL: 30}}
			switch x.Type {
			case dns.TypeA:
				r.Body = &dns.AResource{A: [4]byte{203, 0, 113, n}}
			case dns.TypeAAAA:
				r.Body = &dns.AAAAResource{AAAA: [16]byte{0x20, 1, 0x0d, 0xb8, 0, 0x77, 15: 0x20 + n - 20}}
			}
			if r.Body != nil {
				m.Answers = append(m.Answers, r)
			}
		}
		data, _ := m.Pack()
		return data
	case "plain.example.test.":
		suffix = 20
	case "control.example.test.", "voice.example.test.", "games.example.test.", "cdn.example.test.", "a.games.example.test.", "a.cdn.example.test.", "child.voice.example.test.":
	default:
		if !perfName {
			m.RCode = dns.RCodeNameError
		}
	}
	rr := dns.Resource{Header: dns.ResourceHeader{Name: x.Name, Class: dns.ClassINET, Type: x.Type, TTL: 30}}
	switch x.Type {
	case dns.TypeA:
		rr.Body = &dns.AResource{A: [4]byte{10, 77, 0, suffix}}
	case dns.TypeAAAA:
		rr.Body = &dns.AAAAResource{AAAA: [16]byte{0xfd, 0x77, 15: (suffix/10)*16 + suffix%10}}
	}
	if perfName {
		if x.Type == dns.TypeA {
			rr.Body = &dns.AResource{A: [4]byte{203, 0, 113, 23}}
		}
		if x.Type == dns.TypeAAAA {
			rr.Body = &dns.AAAAResource{AAAA: [16]byte{0x20, 1, 0x0d, 0xb8, 0, 0x77, 15: 0x23}}
		}
	}
	if rr.Body != nil && m.RCode == 0 {
		m.Answers = []dns.Resource{rr}
	}
	data, _ := m.Pack()
	return data
}

// A SOCKS5 test double terminates the probe locally. No outbound dial is possible.
func target(r io.Reader) (string, bool) {
	var t [1]byte
	if _, e := io.ReadFull(r, t[:]); e != nil {
		return "", false
	}
	var host string
	switch t[0] {
	case 1, 4:
		size := 4
		if t[0] == 4 {
			size = 16
		}
		b := make([]byte, size)
		if _, e := io.ReadFull(r, b); e != nil {
			return "", false
		}
		a, _ := netip.AddrFromSlice(b)
		host = a.String()
	case 3:
		if _, e := io.ReadFull(r, t[:]); e != nil {
			return "", false
		}
		b := make([]byte, int(t[0]))
		if _, e := io.ReadFull(r, b); e != nil {
			return "", false
		}
		host = strings.ToLower(string(b))
	default:
		return "", false
	}
	var port uint16
	if binary.Read(r, binary.BigEndian, &port) != nil {
		return "", false
	}
	if perfTLS != nil {
		if (host == "203.0.113.23" || host == "2001:db8:77::23") && port == 443 {
			return "tls/" + host, true
		}
		if host == "203.0.113.53" && port == 53 {
			return "dns", true
		}
	}
	switch host {
	case "203.0.113.22", "203.0.113.23", "2001:db8:77::22", "2001:db8:77::23":
		return host, port == 39091
	case "10.77.0.20", "10.77.0.21", "fd77::20", "fd77::21", "voice.example.test", "cdn.example.test", "a.games.example.test", "a.cdn.example.test",
		"203.0.113.20", "203.0.113.21", "2001:db8:77::20", "2001:db8:77::21":
		return host, port == 39091
	}
	return host, false
}
func socks(c net.Conn) {
	var h [3]byte
	if _, e := io.ReadFull(c, h[:2]); e != nil || h[0] != 5 {
		return
	}
	methods := make([]byte, int(h[1]))
	if _, e := io.ReadFull(c, methods); e != nil || !bytes.Contains(methods, []byte{0}) {
		return
	}
	c.Write([]byte{5, 0})
	if _, e := io.ReadFull(c, h[:]); e != nil || h[0] != 5 || h[2] != 0 {
		return
	}
	host, ok := target(c)
	reply := []byte{5, 0, 0, 1, 10, 77, 0, 2, 4, 56}
	if c.LocalAddr().String() == "203.0.113.2:1080" {
		copy(reply[4:8], []byte{203, 0, 113, 2})
	}
	if h[1] == 3 && host != "" {
		c.Write(reply)
		io.Copy(io.Discard, c)
		return
	}
	if !ok || h[1] != 1 {
		reply[1] = 2
		c.Write(reply)
		return
	}
	if strings.HasPrefix(host, "tls/") {
		c.Write(reply)
		servePerf(c, "socks", host[4:])
		return
	}
	log.Printf("SOCKS CONNECT %s -> %s:39091", c.RemoteAddr(), host)
	c.Write(reply)
	echo(c)
}
func socksUDP(b []byte) []byte {
	if len(b) < 4 || b[0] != 0 || b[1] != 0 || b[2] != 0 {
		return nil
	}
	r := bytes.NewReader(b[3:])
	host, ok := target(r)
	if ok && host == "dns" {
		return append(b[:len(b)-r.Len():len(b)-r.Len()], dnsReply(b[len(b)-r.Len():])...)
	}
	if ok && strings.HasPrefix(host, "tls/") && perfUDP(b[len(b)-r.Len():]) != nil {
		return b
	}
	if !ok || !validEcho(b[len(b)-r.Len():]) {
		return nil
	}
	log.Printf("SOCKS UDP -> %s:39091", host)
	return b
}
