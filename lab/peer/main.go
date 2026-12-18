// Isolated Ethernet test fixture for QEMU. No forwarding to host interfaces.
package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/link/ethernet"
	"github.com/sagernet/gvisor/pkg/tcpip/network/arp"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv6"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"
)

func addr(ip string, port uint16) (tcpip.FullAddress, tcpip.NetworkProtocolNumber) {
	a := netip.MustParseAddr(ip)
	proto := ipv4.ProtocolNumber
	if a.Is6() {
		proto = ipv6.ProtocolNumber
	}
	return tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(a.AsSlice()), Port: port}, proto
}

func network(mac tcpip.LinkAddress, ips []string) (*stack.Stack, *channel.Endpoint) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol, arp.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	ch := channel.New(256, 1514, mac)
	if err := s.CreateNIC(1, ethernet.New(ch)); err != nil {
		panic(err)
	}
	for _, ip := range ips {
		a, n := addr(ip, 0)
		bits := 24
		if n == ipv6.ProtocolNumber {
			bits = 64
		}
		pa := tcpip.ProtocolAddress{Protocol: n, AddressWithPrefix: tcpip.AddressWithPrefix{Address: a.Addr, PrefixLen: bits}}
		if err := s.AddProtocolAddress(1, pa, stack.AddressProperties{}); err != nil {
			panic(err)
		}
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}, {Destination: header.IPv6EmptySubnet, NIC: 1}})
	return s, ch
}

// QEMU socket transport is a sequence of big-endian frame lengths and Ethernet frames.
func wire(c net.Conn, ch *channel.Endpoint) error {
	return wireWithFault(c, ch, nil)
}
func wireWithFault(c net.Conn, ch *channel.Endpoint, fault *gatewayFault) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer c.Close()
	go func() {
		for {
			p := ch.ReadContext(ctx)
			if p == nil {
				return
			}
			v := p.ToView()
			p.DecRef()
			if fault.drop(v.AsSlice(), false) {
				v.Release()
				continue
			}
			frame := binary.BigEndian.AppendUint32(nil, uint32(len(v.AsSlice())))
			frame = append(frame, v.AsSlice()...)
			v.Release()
			if _, err := c.Write(frame); err != nil {
				c.Close()
				return
			}
		}
	}()
	for {
		var n uint32
		if e := binary.Read(c, binary.BigEndian, &n); e != nil {
			return e
		}
		if n < 14 || n > 65535 {
			return fmt.Errorf("invalid length %d", n)
		}
		b := make([]byte, n)
		if _, e := io.ReadFull(c, b); e != nil {
			return e
		}
		if fault.drop(b, true) {
			continue
		}
		p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
		ch.InjectInbound(0, p)
		p.DecRef()
	}
}
func listeners(s *stack.Stack, ip string, port uint16, stream func(net.Conn), datagram func([]byte) []byte) {
	a, n := addr(ip, port)
	if stream != nil {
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
				go func() {
					defer c.Close()
					c.SetDeadline(time.Now().Add(15 * time.Minute))
					stream(c)
				}()
			}
		}()
	}
	u, err := gonet.DialUDP(s, &a, nil, n)
	if err != nil {
		panic(err)
	}
	go func() {
		b := make([]byte, 4096)
		for {
			n, from, e := u.ReadFrom(b)
			if e != nil {
				return
			}
			if resp := datagram(b[:n]); len(resp) > 0 {
				if perfTLS == nil {
					log.Printf("udp %v -> %s:%d", from, ip, port)
				}
				u.WriteTo(resp, from)
			}
		}
	}()
}

var endpoints = []string{"10.77.0.20", "10.77.0.21", "fd77::20", "fd77::21",
	"203.0.113.22", "203.0.113.23", "2001:db8:77::22", "2001:db8:77::23",
	"203.0.113.20", "203.0.113.21", "2001:db8:77::20", "2001:db8:77::21"}

func fixture() (*stack.Stack, *channel.Endpoint) {
	s, ch := network("\x52\x54\x00\x77\x00\x02", append([]string{"10.77.0.2", "10.77.0.53", "fd77::2", "10.78.0.2", "fd78::2", "203.0.113.2"}, endpoints...))
	for _, ip := range endpoints {
		if perfTLS != nil && (ip == "203.0.113.23" || ip == "2001:db8:77::23") {
			listeners(s, ip, 443, func(c net.Conn) { servePerf(c, "plain", ip) }, perfUDP)
		}
		listeners(s, ip, 39091, func(c net.Conn) { log.Printf("direct tcp %s -> %s", c.RemoteAddr(), ip); echo(c) }, func(b []byte) []byte {
			if validEcho(b) {
				return b
			}
			return nil
		})
	}
	if perfTLS != nil {
		a, n := addr("203.0.113.53", 53)
		if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: n, AddressWithPrefix: tcpip.AddressWithPrefix{Address: a.Addr, PrefixLen: 32}}, stack.AddressProperties{}); err != nil {
			panic(err)
		}
		listeners(s, "203.0.113.53", 53, nil, dnsReply)
	}
	listeners(s, "10.77.0.53", 53, nil, dnsReply)
	listeners(s, "10.77.0.2", 1080, socks, socksUDP)
	listeners(s, "203.0.113.2", 1080, socks, socksUDP)
	return s, ch
}
func main() {
	if len(os.Args) == 3 && os.Args[1] == "-perf" {
		initPerf(os.Args[2])
	}
	l, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		log.Fatal(e)
	}
	fmt.Println(l.Addr())
	l.SetDeadline(time.Now().Add(30 * time.Second))
	c, e := l.Accept()
	l.Close()
	if e != nil {
		log.Fatal(e)
	}
	var s *stack.Stack
	var ch *channel.Endpoint
	var fault *gatewayFault
	if len(os.Args) == 2 && os.Args[1] == "-internet" {
		s, ch = liveFixture()
	} else if len(os.Args) == 2 && os.Args[1] == "-online-failover" {
		s, ch = onlineFixture()
		fault = installFault(s, true)
		fault.wanOnly = true
	} else {
		s, ch = fixture()
		if len(os.Args) == 2 && (os.Args[1] == "-outage" || os.Args[1] == "-failover") {
			fault = installFault(s, os.Args[1] == "-failover")
		}
		log.Println("private Ethernet link up")
	}
	defer s.Close()
	if e = wireWithFault(c, ch, fault); e != nil && e != io.EOF {
		log.Print(e)
	}
}
