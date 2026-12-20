package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// Accept only a successful IPv4 Binding reply to our own transaction.
func mapped(buf, req []byte) string {
	be := binary.BigEndian
	if len(buf) < 20 || len(req) != 20 || be.Uint16(buf) != 0x101 || int(be.Uint16(buf[2:])) != len(buf)-20 || !bytes.Equal(buf[4:20], req[4:]) {
		return ""
	}
	for attrs := buf[20:]; len(attrs) >= 4; {
		n := int(be.Uint16(attrs[2:]))
		size := 4 + ((n + 3) &^ 3)
		if size > len(attrs) {
			return ""
		}
		if be.Uint16(attrs) == 0x20 && n == 8 && attrs[5] == 1 {
			var ip [4]byte
			for i := range ip {
				ip[i] = attrs[8+i] ^ req[4+i]
			}
			if a := netip.AddrFrom4(ip); a.IsGlobalUnicast() && !a.IsPrivate() {
				return a.String()
			}
		}
		attrs = attrs[size:]
	}
	return ""
}

func udpProbe(mode, target string) observation {
	var o observation
	name, fixed, _ := strings.Cut(target, "=")
	if fixed == "" {
		fixed = name
	}
	port := "443"
	if mode == "stun" {
		fixed, port, _ = strings.Cut(fixed, ":")
	}
	addr, e := net.ResolveUDPAddr("udp4", net.JoinHostPort(fixed, port))
	if e != nil {
		o.Failure = "dns"
		return o
	}
	o.IP = addr.String()
	if mode == "stun" {
		c, e := net.DialUDP("udp4", nil, addr)
		if e != nil {
			return o
		}
		defer c.Close()
		o.Local = c.LocalAddr().(*net.UDPAddr).IP.String()
		req := make([]byte, 20)
		binary.BigEndian.PutUint16(req, 1)
		binary.BigEndian.PutUint32(req[4:], 0x2112a442)
		rand.Read(req[8:])
		buf := make([]byte, 1500)
		for range 2 {
			c.SetDeadline(time.Now().Add(2500 * time.Millisecond))
			if _, e = c.Write(req); e != nil {
				continue
			}
			n, e := c.Read(buf)
			if e == nil {
				o.Exit = mapped(buf[:n], req)
				if o.Exit != "" {
					break
				}
			}
		}
		return o
	}
	u, e := net.ListenUDP("udp4", nil)
	if e != nil {
		return o
	}
	defer u.Close()
	o.Local = u.LocalAddr().(*net.UDPAddr).IP.String()
	tr := &http3.Transport{TLSClientConfig: &tls.Config{ServerName: name, RootCAs: roots},
		QUICConfig: &quic.Config{DisablePathMTUDiscovery: true, InitialPacketSize: 1200, HandshakeIdleTimeout: 5 * time.Second},
		Dial: func(ctx context.Context, _ string, tc *tls.Config, qc *quic.Config) (*quic.Conn, error) {
			return quic.Dial(ctx, u, addr, tc, qc)
		}}
	defer tr.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
	defer cancel()
	path := "/cdn-cgi/trace"
	if mode == "youtube" {
		path = "/"
	}
	if mode == "thumbnail" {
		path = "/vi/dQw4w9WgXcQ/hqdefault.jpg"
	}
	req, e := http.NewRequestWithContext(ctx, "GET", "https://"+name+path, nil)
	if e != nil {
		return o
	}
	res, e := tr.RoundTrip(req)
	if e != nil {
		return o
	}
	defer res.Body.Close()
	if res.ProtoMajor != 3 || res.StatusCode != 200 || res.TLS == nil || res.TLS.NegotiatedProtocol != "h3" || len(res.TLS.VerifiedChains) == 0 {
		return o
	}
	body, e := io.ReadAll(io.LimitReader(res.Body, 16384))
	if e != nil {
		return o
	}
	if mode == "youtube" || mode == "thumbnail" {
		if len(body) > 1000 && ((mode == "youtube" && strings.HasPrefix(res.Header.Get("Content-Type"), "text/html")) || (mode == "thumbnail" && strings.HasPrefix(res.Header.Get("Content-Type"), "image/"))) {
			o.Exit = "ok"
		}
		return o
	}
	for _, line := range strings.Split(string(body), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "ip="); ok {
			if a, e := netip.ParseAddr(v); e == nil && a.IsGlobalUnicast() && !a.IsPrivate() {
				o.Exit = a.String()
			}
		}
	}
	return o
}

type datagramTrial struct {
	mode, target string
	before       observation
}

func startTrial(mode string, hosts ...string) datagramTrial {
	for _, host := range hosts {
		b := call("control", mode+"|"+host)
		if b.Exit == "" || !plainLocal(b) {
			continue
		}
		target := b.IP
		if mode == "h3" {
			ip, _, _ := net.SplitHostPort(b.IP)
			target = host + "=" + ip
		}
		fmt.Println("BASELINE", mode, "verified")
		return datagramTrial{mode, mode + "|" + target, b}
	}
	fmt.Println("FAIL baseline", mode)
	return datagramTrial{mode: mode}
}
func plainLocal(o observation) bool { return o.Local == direct || o.Local == "0.0.0.0" }
func (t datagramTrial) original(o observation) bool {
	return t.before.Exit != "" && plainLocal(o) && o.Exit == t.before.Exit && o.IP == t.before.IP
}
func (t datagramTrial) active(proxy string) bool {
	if t.target == "" {
		return false
	}
	a := call("control", t.target)
	if !t.original(a) {
		fmt.Printf("CONTROL %s localDirect=%t sameTarget=%t reply=%t\n", t.mode, plainLocal(a), a.IP == t.before.IP, a.Exit != "")
		if t.mode == "stun" && a.Exit == "" && a.IP == t.before.IP && a.Local == direct {
			// Retry only a missing reply on a verified direct socket.
			time.Sleep(time.Second)
			a = call("control", t.target)
		}
	}
	b := call("selected", t.target)
	same := b.IP == t.before.IP && a.IP == t.before.IP
	through := b.Exit != "" && b.Exit != t.before.Exit && b.Exit == proxy
	fmt.Printf("UDP %s direct=%t selectedTun=%t reply=%t sameTarget=%t proxyExit=%t\n", t.mode, t.original(a), b.Local == tun, b.Exit != "", same, through)
	return same && t.original(a) && b.Local == tun && through
}
func (t datagramTrial) restored() bool {
	if t.target == "" {
		return false
	}
	ok := t.original(call("selected", t.target))
	fmt.Printf("AFTER %s restored=%t\n", t.mode, ok)
	return ok
}
