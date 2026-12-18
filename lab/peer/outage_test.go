package main

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func TestFailoverFaultIsolation(t *testing.T) {
	f := &gatewayFault{dual: true, started: time.Now()}
	for _, in := range []bool{false, true} {
		for _, link := range []byte{0x77, 0x78} {
			for _, ip := range []string{"203.0.113.2", "203.0.113.21", "2001:db8:77::21"} {
				frame := make([]byte, 70)
				macOffset := 0
				addr := netip.MustParseAddr(ip)
				ipOffset := 14 + 12
				binary.BigEndian.PutUint16(frame[12:], 0x800)
				if addr.Is6() {
					ipOffset = 14 + 8
					binary.BigEndian.PutUint16(frame[12:], 0x86dd)
				}
				if in {
					macOffset = 6
					ipOffset += addr.BitLen() / 8
				}
				copy(frame[macOffset:], []byte{0x52, 0x54, 0, link, 0, 0x10})
				copy(frame[ipOffset:], addr.AsSlice())
				if f.drop(frame, in) != (link == 0x77) {
					t.Fatalf("link %x target %s inbound %v", link, ip, in)
				}
			}
		}
	}
}

func TestSilentGateway(t *testing.T) {
	for _, test := range []struct {
		addr  string
		block bool
	}{
		{"10.77.0.2", true}, {"fd77::2", true}, {"203.0.113.2", true}, {"2001:db8:77::21", true},
		{"10.77.0.53", false}, {"10.77.0.21", false}, {"fd77::21", false},
	} {
		for _, in := range []bool{false, true} {
			a := netip.MustParseAddr(test.addr)
			f := make([]byte, 80)
			offset := 14
			if a.Is4() {
				binary.BigEndian.PutUint16(f[12:], 0x800)
				offset += 12
			} else {
				binary.BigEndian.PutUint16(f[12:], 0x86dd)
				offset += 8
			}
			if in {
				offset += len(a.AsSlice())
			}
			copy(f[offset:], a.AsSlice())
			g := &gatewayFault{}
			if g.drop(f, in) {
				t.Fatal("blocked before cut")
			}
			g.started = time.Now()
			if g.drop(f, in) != test.block {
				t.Fatalf("%v inbound=%v", test, in)
			}
			g.wanOnly = true
			if g.drop(f, in) != (test.block && a != gw4 && a != gw6) {
				t.Fatalf("WAN-only fault %v inbound=%v", test, in)
			}
			g.wanOnly = false
			g.started = time.Now().Add(-outageDuration)
			if g.drop(f, in) {
				t.Fatal("blocked after deadline")
			}
		}
	}
	arp := make([]byte, 42)
	binary.BigEndian.PutUint16(arp[12:], 0x806)
	copy(arp[38:], gw4.AsSlice())
	nd := make([]byte, 78)
	binary.BigEndian.PutUint16(nd[12:], 0x86dd)
	nd[20] = 58
	nd[54] = 135
	copy(nd[62:], gw6.AsSlice())
	if blockedEndpoint(arp, true) != gw4 || blockedEndpoint(nd, true) != gw6 {
		t.Fatal("neighbor probes must be dropped")
	}
}
