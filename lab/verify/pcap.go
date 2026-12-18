// The fixture sends one small probe at a time. This decoder intentionally
// accepts only unfragmented Ethernet/IP frames in QEMU's little-endian pcap.
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
)

type observation struct {
	token         string
	link          byte
	frame         int
	seq           uint32
	flags         byte
	protocol      string
	local, remote netip.AddrPort
	target        string
}

var be = binary.BigEndian

func parseAddr(b []byte) netip.Addr { a, _ := netip.AddrFromSlice(b); return a }
func socksTarget(b []byte, port uint16) (string, error) {
	if len(b) < 1 {
		return "", fmt.Errorf("missing address")
	}
	size := 0
	kind := b[0]
	switch b[0] {
	case 1:
		size = 4
	case 4:
		size = 16
	case 3:
		if len(b) < 2 {
			return "", fmt.Errorf("missing length")
		}
		size = int(b[1])
		b = b[1:]
	default:
		return "", fmt.Errorf("unexpected SOCKS address")
	}
	if len(b) < size+3 || be.Uint16(b[1+size:]) != port {
		return "", fmt.Errorf("bad target")
	}
	if kind == 1 || kind == 4 {
		return parseAddr(b[1 : 1+size]).String(), nil
	}
	return string(b[1 : 1+size]), nil
}
func payload(f []byte) (o observation, data []byte, syn bool) {
	if len(f) < 34 || (!bytes.Equal(f[6:12], []byte{0x52, 0x54, 0, 0x77, 0, 0x10}) && !bytes.Equal(f[6:12], []byte{0x52, 0x54, 0, 0x78, 0, 0x10})) {
		return
	}
	return transport(f)
}
func transport(f []byte) (o observation, data []byte, syn bool) {
	if len(f) < 34 {
		return
	}
	o.link = f[9]
	var src, dst netip.Addr
	var proto byte
	b := f[14:]
	switch be.Uint16(f[12:]) {
	case 0x800:
		start, end := int(b[0]&15)*4, int(be.Uint16(b[2:]))
		if end > len(b) || start < 20 || end < start || be.Uint16(b[6:])&0x3fff != 0 {
			return
		}
		src, dst = parseAddr(b[12:16]), parseAddr(b[16:20])
		proto = b[9]
		b = b[start:end]
	case 0x86dd:
		if len(b) < 40 {
			return
		}
		end := 40 + int(be.Uint16(b[4:]))
		if end > len(b) {
			return
		}
		src, dst = parseAddr(b[8:24]), parseAddr(b[24:40])
		proto = b[6]
		b = b[40:end]
	default:
		return
	}
	if len(b) < 8 {
		return
	}
	o.local = netip.AddrPortFrom(src, be.Uint16(b))
	o.remote = netip.AddrPortFrom(dst, be.Uint16(b[2:]))
	switch proto {
	case 6:
		if len(b) < 20 {
			return
		}
		i := int(b[12]>>4) * 4
		if i < 20 || i > len(b) {
			return
		}
		o.protocol = "tcp"
		o.seq = be.Uint32(b[4:])
		o.flags = b[13]
		data = b[i:]
		syn = b[13]&2 != 0
	case 17:
		o.protocol = "udp"
		data = b[8:]
	}
	return
}
func readPCAP(path string) ([]observation, error) { return decode(path, false) }
func decode(path string, online bool) ([]observation, error) {
	b, e := os.ReadFile(path)
	if e != nil {
		return nil, e
	}
	le := binary.LittleEndian
	if len(b) < 24 || le.Uint32(b) != 0xa1b2c3d4 || le.Uint32(b[20:]) != 1 {
		return nil, fmt.Errorf("expected QEMU Ethernet pcap")
	}
	b = b[24:]
	connects := map[netip.AddrPort]string{}
	var probes []observation
	outstanding := map[string]bool{}
	next := map[string]uint32{}
	for frame := 1; len(b) > 0; frame++ {
		if len(b) < 16 {
			return nil, fmt.Errorf("short header")
		}
		size := int(le.Uint32(b[8:]))
		if len(b)-16 < size || size != int(le.Uint32(b[12:])) {
			return nil, fmt.Errorf("short frame %d", frame)
		}
		o, data, syn := payload(b[16 : 16+size])
		if !online && (o.local.Addr() == netip.MustParseAddr("172.31.254.1") || o.local.Addr() == netip.MustParseAddr("fd73:616b:6f70::1")) {
			return nil, fmt.Errorf("TUN source on Ethernet frame %d", frame)
		}
		o.frame = frame
		b = b[16+size:]
		if o.protocol == "" {
			continue
		}
		tuple := o.local.String() + "->" + o.remote.String()
		if online {
			if o.remote.Port() == 443 && (syn || o.protocol == "udp") {
				if !outstanding[tuple] {
					probes = append(probes, o)
					outstanding[tuple] = true
				}
			} else if (o.remote == netip.MustParseAddrPort("10.77.0.2:1080") || o.remote == netip.MustParseAddrPort("203.0.113.2:1080")) && !outstanding[tuple] && len(data) > 3 {
				if (o.protocol == "tcp" && bytes.HasPrefix(data, []byte{5, 1, 0})) || (o.protocol == "udp" && bytes.HasPrefix(data, []byte{0, 0, 0})) {
					o.target, e = socksTarget(data[3:], 443)
					if e != nil {
						return nil, fmt.Errorf("frame %d: %w", frame, e)
					}
					probes = append(probes, o)
					outstanding[tuple] = true
				}
			}
			continue
		}
		if o.remote.Port() == 39091 {
			if syn {
				delete(next, tuple)
				outstanding[tuple] = true
			}
			if len(data) == 0 {
				continue
			}
			if o.protocol == "tcp" {
				// Windows sends an idle ACK with a zero byte at SND.NXT-1.
				// Recognize it only on an already observed stream.
				if n, ok := next[tuple]; ok && o.flags == 0x10 && o.seq+1 == n && len(data) == 1 && data[0] == 0 {
					fmt.Printf("keepalive frame=%d %s\n", frame, tuple)
					continue
				}
				next[tuple] = o.seq + uint32(len(data))
				delete(outstanding, tuple)
			}
			o.target = o.remote.Addr().String()
		} else if o.remote == netip.MustParseAddrPort("10.77.0.2:1080") || o.remote == netip.MustParseAddrPort("203.0.113.2:1080") {
			if o.protocol == "tcp" {
				if bytes.HasPrefix(data, []byte{5, 1, 0}) && len(data) > 3 {
					host, e := socksTarget(data[3:], 39091)
					if e != nil {
						return nil, fmt.Errorf("frame %d: %w", frame, e)
					}
					connects[o.local] = host
				}
				if !bytes.HasSuffix(data, []byte("zakopw-probe/1")) && !outageToken(data) {
					continue
				}
				o.target = connects[o.local]
			} else {
				if len(data) < 4 || !bytes.Equal(data[:3], []byte{0, 0, 0}) {
					return nil, fmt.Errorf("invalid datagram %d", frame)
				}
				o.target, e = socksTarget(data[3:], 39091)
				if e != nil {
					return nil, fmt.Errorf("frame %d UDP target: %w", frame, e)
				}
			}
		} else {
			continue
		}
		if outageToken(data) {
			o.token = string(data[len(data)-14:])
		}
		if o.target == "" || (o.token == "" && !bytes.HasSuffix(data, []byte("zakopw-probe/1"))) {
			return nil, fmt.Errorf("unexpected traffic frame %d", frame)
		}
		probes = append(probes, o)
	}
	if !online && len(outstanding) > 0 {
		return nil, fmt.Errorf("direct SYNs without probes: %v", outstanding)
	}
	return probes, nil
}

func outageToken(b []byte) bool {
	return len(b) >= 14 && string(b[len(b)-14:len(b)-12]) == "zw"
}
