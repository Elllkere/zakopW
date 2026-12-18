package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip/stack"
)

// In-process QEMU fixture only. The control address is on the guest LAN.
// A single timed outage silences both next hops and all off-link services.
type gatewayFault struct {
	mu      sync.Mutex
	started time.Time
	drops   [2]int
	dual    bool
	wanOnly bool
	cycle   int
}

const outageDuration = 26 * time.Second

func installFault(s *stack.Stack, dual bool) *gatewayFault {
	f := &gatewayFault{dual: dual}
	listeners(s, "10.77.0.53", 39092, nil, f.control)
	ips := []string{"10.77.0.2", "fd77::2"}
	if dual {
		ips = append(ips, "10.78.0.2", "fd78::2", "203.0.113.21", "2001:db8:77::21")
	}
	for _, ip := range ips {
		listeners(s, ip, 39092, nil, func(b []byte) []byte {
			if string(b) == "ping" {
				return []byte("pong")
			}
			return nil
		})
	}
	return f
}
func (f *gatewayFault) control(b []byte) []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	if (string(b) == "cut" && f.started.IsZero()) || (f.dual && string(b) == "repeat" && f.cycle == 1 && time.Since(f.started) > outageDuration+time.Second) {
		f.cycle++
		f.drops = [2]int{}
		f.started = time.Now()
		log.Print("FAULT cut 26000ms")
		time.AfterFunc(outageDuration, func() {
			f.mu.Lock()
			defer f.mu.Unlock()
			log.Printf("FAULT restored after=%v dropped4=%d dropped6=%d", time.Since(f.started), f.drops[0], f.drops[1])
		})
	} else if string(b) != "status" {
		return nil
	}
	if f.started.IsZero() {
		return []byte("ready")
	}
	d := time.Since(f.started)
	state := "down"
	if d >= outageDuration {
		state = "up"
	}
	return []byte(fmt.Sprintf("%s %d %d %d", state, d.Milliseconds(), f.drops[0], f.drops[1]))
}

var gw4 = netip.MustParseAddr("10.77.0.2")
var gw6 = netip.MustParseAddr("fd77::2")
var wan4 = netip.MustParsePrefix("203.0.113.0/24")
var wan6 = netip.MustParsePrefix("2001:db8:77::/64")

func blockedEndpoint(frame []byte, inbound bool) netip.Addr {
	if len(frame) < 14 {
		return netip.Addr{}
	}
	b := frame[14:]
	var addr []byte
	switch binary.BigEndian.Uint16(frame[12:]) {
	case 0x806:
		if len(b) < 28 {
			return netip.Addr{}
		}
		addr = b[14:18]
		if inbound {
			addr = b[24:28]
		}
	case 0x800:
		if len(b) < 20 {
			return netip.Addr{}
		}
		addr = b[12:16]
		if inbound {
			addr = b[16:20]
		}
	case 0x86dd:
		if len(b) < 40 {
			return netip.Addr{}
		}
		addr = b[8:24]
		if inbound {
			addr = b[24:40]
		}
		if len(b) >= 64 && b[6] == 58 && (b[40] == 135 || b[40] == 136) {
			addr = b[48:64]
		}
	}
	a, _ := netip.AddrFromSlice(addr)
	if a == gw4 || a == gw6 || wan4.Contains(a) || wan6.Contains(a) {
		return a
	}
	return netip.Addr{}
}

func (f *gatewayFault) drop(frame []byte, inbound bool) bool {
	if f == nil {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.started.IsZero() || time.Since(f.started) >= outageDuration {
		return false
	}
	a := blockedEndpoint(frame, inbound)
	if !a.IsValid() || (f.wanOnly && (a == gw4 || a == gw6)) {
		return false
	}
	// Both virtual NICs share the same peer. Drop WAN traffic only on
	// the failed NIC, keeping the other next hop and its WAN path alive.
	if f.dual && a != gw4 && a != gw6 {
		mac := frame[:6]
		if inbound {
			mac = frame[6:12]
		}
		if bytes.Equal(mac, []byte{0x52, 0x54, 0, 0x78, 0, 0x10}) {
			return false
		}
	}
	i := 0
	if a.Is6() {
		i = 1
	}
	f.drops[i]++
	return true
}
