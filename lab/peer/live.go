// Explicit online mode. Only a fixed set of destinations is reachable from
// the private Ethernet. Both TLS and QUIC terminate in the guest and the site.
package main

import (
	"context"
	"encoding/binary"
	"io"
	"log"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	dns "golang.org/x/net/dns/dnsmessage"
)

type sites map[string]netip.Addr

func (m sites) resolve(b []byte) []byte {
	var q dns.Message
	if q.Unpack(b) != nil || q.Response || len(q.Questions) != 1 {
		return nil
	}
	x := q.Questions[0]
	a, ok := m[strings.TrimSuffix(strings.ToLower(x.Name.String()), ".")]
	r := dns.Message{Header: dns.Header{ID: q.ID, Response: true, RecursionAvailable: true, RecursionDesired: q.RecursionDesired}, Questions: q.Questions}
	if !ok {
		r.RCode = dns.RCodeNameError
	} else if x.Type == dns.TypeA {
		r.Answers = []dns.Resource{{Header: dns.ResourceHeader{Name: x.Name, Class: dns.ClassINET, Type: x.Type, TTL: 120}, Body: &dns.AResource{A: a.As4()}}}
	}
	out, _ := r.Pack()
	return out
}
func liveFixture() (*stack.Stack, *channel.Endpoint) {
	m := sites{}
	ips := []string{"10.77.0.2", "10.77.0.53", "fd77::2"}
	seen := map[string]bool{}
	for _, host := range []string{"discord.com", "gateway.discord.gg", "www.google.com", "cloudflare-quic.com", "www.cloudflare.com", "www.microsoft.com", "example.com"} {
		ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
		list, e := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
		cancel()
		if e != nil {
			log.Printf("DNS %s %v", host, e)
			continue
		}
		for _, a := range list {
			a = a.Unmap()
			if !a.Is4() || !a.IsGlobalUnicast() || a.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(a) || a.As4()[0] >= 224 || a.As4()[0] == 0 {
				continue
			}
			log.Printf("SITE %s %s", host, a)
			m[host] = a
			if !seen[a.String()] {
				seen[a.String()] = true
				ips = append(ips, a.String())
			}
			break
		}
	}
	s, ch := network("\x52\x54\x00\x77\x00\x02", ips)
	listeners(s, "10.77.0.53", 53, nil, m.resolve)
	for ip := range seen {
		m.bridge(s, ip, 443)
	}
	m.bridge(s, "10.77.0.2", 1080)
	return s, ch
}
func domain(b []byte) (string, int) {
	if len(b) < 4 || b[0] != 3 {
		return "", 0
	}
	n := int(b[1]) + 4
	if len(b) < n || binary.BigEndian.Uint16(b[n-2:]) != 443 {
		return "", 0
	}
	return strings.ToLower(string(b[2 : n-2])), n
}
func (m sites) relay(c net.Conn, ip string, proxy bool) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(60 * time.Second))
	host := "direct"
	reply := []byte{5, 0, 0, 1, 10, 77, 0, 2, 4, 56}
	if proxy {
		var h [4]byte
		if _, e := io.ReadFull(c, h[:2]); e != nil || h[0] != 5 || h[1] != 1 {
			return
		}
		if _, e := io.ReadFull(c, h[:1]); e != nil || h[0] != 0 {
			return
		}
		c.Write([]byte{5, 0})
		if _, e := io.ReadFull(c, h[:]); e != nil || h[0] != 5 || h[2] != 0 {
			return
		}
		if h[1] == 3 {
			c.Write(reply)
			io.Copy(io.Discard, c)
			return
		}
		if h[1] != 1 {
			return
		}
		switch h[3] {
		case 1, 4:
			size := 4
			if h[3] == 4 {
				size = 16
			}
			b := make([]byte, size+2)
			if _, err := io.ReadFull(c, b); err != nil || binary.BigEndian.Uint16(b[size:]) != 443 {
				return
			}
			addr, _ := netip.AddrFromSlice(b[:size])
			host = addr.String()
		case 3:
			b := make([]byte, 259)
			b[0] = 3
			if _, e := io.ReadFull(c, b[1:2]); e != nil {
				return
			}
			if _, e := io.ReadFull(c, b[2:4+int(b[1])]); e != nil {
				return
			}
			host, _ = domain(b)
		default:
			return
		}
		a, ok := m[host]
		if !ok {
			return
		}
		ip = a.String()
	}
	log.Printf("TCP %s %s %s", c.RemoteAddr(), host, ip)
	out, e := net.DialTimeout("tcp4", ip+":443", 9*time.Second)
	if e != nil {
		log.Printf("dial %s %v", ip, e)
		return
	}
	defer out.Close()
	out.SetDeadline(time.Now().Add(50 * time.Second))
	if proxy {
		c.Write(reply)
	}
	go func() { io.Copy(out, c); out.(*net.TCPConn).CloseWrite() }()
	io.Copy(c, out)
}
func (m sites) bridge(s *stack.Stack, ip string, port uint16) {
	m.tcpBridge(s, ip, ip, port)
	m.udpBridge(s, ip, port)
}
func (m sites) tcpBridge(s *stack.Stack, ip, dest string, port uint16) {
	a, n := addr(ip, port)
	l, err := gonet.ListenTCP(s, a, n)
	if err != nil {
		panic(err)
	}
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			go m.relay(c, dest, port == 1080)
		}
	}()
}
func (m sites) udpBridge(s *stack.Stack, ip string, port uint16) {
	a, n := addr(ip, port)
	u, err := gonet.DialUDP(s, &a, nil, n)
	if err != nil {
		panic(err)
	}
	go func() {
		// Bound to one short run. Keep one UDP association per guest source and target.
		peers := map[string]net.Conn{}
		b := make([]byte, 65535)
		for {
			size, from, e := u.ReadFrom(b)
			if e != nil {
				return
			}
			p := b[:size]
			var hdr []byte
			dest := ip
			host := "direct"
			if port == 1080 {
				if len(p) < 4 || string(p[:3]) != "\x00\x00\x00" {
					continue
				}
				h, k := domain(p[3:])
				site, ok := m[h]
				if !ok {
					continue
				}
				host = h
				dest = site.String()
				hdr = append([]byte(nil), p[:3+k]...)
				p = p[3+k:]
			}
			key := from.String() + "/" + host
			out := peers[key]
			if out == nil {
				if len(peers) >= 64 {
					continue
				}
				out, e = net.Dial("udp4", dest+":443")
				if e != nil {
					continue
				}
				log.Printf("UDP %s %s %s", from, host, dest)
				peers[key] = out
				out.SetDeadline(time.Now().Add(60 * time.Second))
				go func(c net.Conn, src net.Addr, prefix []byte) {
					defer c.Close()
					buf := make([]byte, 65535)
					for {
						nr, e := c.Read(buf)
						if e != nil {
							return
						}
						if _, e = u.WriteTo(append(prefix, buf[:nr]...), src); e != nil {
							return
						}
					}
				}(out, from, hdr)
			}
			out.Write(p)
		}
	}()
}
