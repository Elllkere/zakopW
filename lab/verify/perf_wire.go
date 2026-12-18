package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	dns "golang.org/x/net/dns/dnsmessage"
	"io"
	"net/netip"
	"os"
	"strings"
)

type perfWire struct {
	tcp map[string]string
	udp map[string]string
	dns map[string]string
}

// Save the outbound SYNs, SOCKS requests, DNS queries and UDP probes.
// The incoming TLS bodies alone are >200 MiB. Never alter the original trace.
func loadPerfWire(file, save string) (perfWire, error) {
	w := perfWire{map[string]string{}, map[string]string{}, map[string]string{}}
	f, e := os.Open(file)
	if e != nil {
		return w, e
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 1<<20)
	le := binary.LittleEndian
	h := make([]byte, 24)
	if _, e = io.ReadFull(r, h); e != nil || le.Uint32(h) != 0xa1b2c3d4 || le.Uint32(h[20:]) != 1 {
		return w, fmt.Errorf("pcap header")
	}
	var out io.Writer = io.Discard
	if save != "" {
		dst, err := os.OpenFile(save, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return w, err
		}
		defer dst.Close()
		out = dst
	}
	if _, e = out.Write(h); e != nil {
		return w, e
	}
	buf := make([]byte, 65536+16)
	for {
		if _, e = io.ReadFull(r, buf[:16]); e == io.EOF {
			break
		}
		if e != nil {
			return w, e
		}
		n := int(le.Uint32(buf[8:]))
		if n > 65536 || n != int(le.Uint32(buf[12:])) {
			return w, fmt.Errorf("truncated packet")
		}
		if _, e = io.ReadFull(r, buf[16:16+n]); e != nil {
			return w, e
		}
		o, b, syn := payload(buf[16 : 16+n])
		if o.protocol == "" {
			continue
		}
		remote := o.remote.String()
		socks := remote == "10.77.0.2:1080"
		name := o.remote.Addr().String()
		if name != "203.0.113.23" && name != "2001:db8:77::23" && !socks && remote != "203.0.113.53:53" {
			continue
		}
		if o.local.Addr().String() != "10.77.0.10" && o.local.Addr().String() != "fd77::10" {
			return w, fmt.Errorf("unexpected Ethernet source %s", o.local)
		}
		if o.protocol == "tcp" {
			if !socks && syn && o.remote.Port() == 443 {
				w.tcp[o.local.String()+" "+name] = "plain"
			} else if socks && len(b) > 4 && bytes.HasPrefix(b, []byte{5, 1, 0}) && b[3] != 0 {
				ip, err := socksTarget(b[3:], 443)
				if err != nil {
					continue
				}
				w.tcp[o.local.String()+" "+ip] = "socks"
			} else {
				continue
			}
		} else {
			port := o.remote.Port()
			if socks {
				if len(b) < 10 || !bytes.Equal(b[:3], []byte{0, 0, 0}) {
					continue
				}
				end := 10
				if b[3] == 4 {
					end = 22
				} else if b[3] == 3 {
					end = 7 + int(b[4])
				}
				if len(b) < end {
					continue
				}
				port = be.Uint16(b[end-2 : end])
				name, e = socksTarget(b[3:], port)
				if e != nil {
					return w, e
				}
				b = b[end:]
			}
			if port == 443 && len(b) == 96 && string(b[:4]) == "PERF" {
				key := strings.TrimRight(string(b[4:]), "\x00")
				tag := fmt.Sprintf("%t %s %s", socks, o.local, name)
				if old := w.udp[key]; old != "" && old != tag {
					return w, fmt.Errorf("split UDP path %s", key)
				}
				w.udp[key] = tag
			} else if port == 53 && name == "203.0.113.53" {
				var msg dns.Message
				if msg.Unpack(b) != nil || len(msg.Questions) != 1 {
					continue
				}
				q := strings.ToLower(msg.Questions[0].Name.String())
				if !strings.HasSuffix(q, ".perf.test.") {
					continue
				}
				key := strings.TrimSuffix(q, ".perf.test.")
				path := "plain"
				if socks {
					path = "socks"
				}
				if old := w.dns[key]; old != "" && old != path {
					return w, fmt.Errorf("split DNS path %s", key)
				}
				w.dns[key] = path
			} else {
				continue
			}
		}
		if _, e = out.Write(buf[:16+n]); e != nil {
			return w, e
		}
	}
	return w, nil
}
func checkSource(s string, v6, tun bool) bool {
	a, e := netip.ParseAddrPort(s)
	if e != nil {
		return false
	}
	ip := "10.77.0.10"
	if v6 {
		ip = "fd77::10"
	}
	if tun {
		ip = "172.31.254.1"
		if v6 {
			ip = "fd73:616b:6f70::1"
		}
	}
	return a.Addr().String() == ip
}
