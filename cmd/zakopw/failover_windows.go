package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
	"zakopw/internal/health"
	"zakopw/internal/labweb"

	"golang.org/x/sys/windows"
	ip "golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// Only the isolated two-NIC fixture answers these probes. This opt-in
// experiment owns two expiring standby routes and never edits the primary.
const (
	standbyMetric   = 300
	preferredMetric = 5
	standbyTTL      = 12
)

type gatewayState struct {
	backup       bool
	misses, hits int
}

func (s *gatewayState) observe(primary, standby bool) {
	if primary {
		s.misses = 0
		if s.hits < 3 {
			s.hits++
		}
	} else {
		s.hits = 0
		if s.misses < 3 {
			s.misses++
		}
	}
	if !s.backup && s.misses == 3 && standby {
		s.backup = true
	}
	if s.backup && (s.hits == 3 || (!standby && primary)) {
		s.backup = false
	}
}

type labStandby struct {
	id      ip.LUID
	entries [2]standbyEntry
}
type standbyEntry struct {
	dst    netip.Prefix
	via    netip.Addr
	state  gatewayState
	owned  bool
	metric uint32
}

var labLinks = [2][2]string{{"10.77.0.10", "fd77::10"}, {"10.78.0.10", "fd78::10"}}
var labHops = [2][2]string{{"10.77.0.2", "fd77::2"}, {"10.78.0.2", "fd78::2"}}

func openStandby() (*labStandby, error) {
	// Called only after startWFP has checked the guest hostname and marker.
	adapters, e := net.Interfaces()
	if e != nil {
		return nil, e
	}
	var links [2]ip.LUID
	for _, nic := range adapters {
		for i, mac := range []string{"52:54:00:77:00:10", "52:54:00:78:00:10"} {
			if nic.HardwareAddr.String() != mac {
				continue
			}
			if links[i] != 0 {
				return nil, fmt.Errorf("duplicate guest adapter")
			}
			links[i], e = ip.LUIDFromIndex(uint32(nic.Index))
			if e != nil {
				return nil, e
			}
		}
	}
	if links[0] == 0 || links[1] == 0 {
		return nil, fmt.Errorf("requires both isolated guest NICs")
	}
	s := &labStandby{id: links[1]}
	for j, p := range []string{"0.0.0.0/0", "::/0"} {
		for i, id := range links {
			if _, e = id.IPAddress(netip.MustParseAddr(labLinks[i][j])); e != nil {
				return nil, e
			}
			link, e := id.IPInterface([]ip.AddressFamily{windows.AF_INET, windows.AF_INET6}[j])
			if e != nil {
				return nil, e
			}
			if !link.Connected || link.WeakHostSend || link.ForwardingEnabled || link.DisableDefaultRoutes || link.Metric != []uint32{50, 10}[i] {
				return nil, fmt.Errorf("unexpected lab link %d/%d", i, j)
			}
		}
		dst := netip.MustParsePrefix(p)
		primary, e := links[0].Route(dst, netip.MustParseAddr(labHops[0][j]))
		if e != nil || primary.Metric != 20 {
			return nil, fmt.Errorf("expected guest primary route for %s", p)
		}
		s.entries[j] = standbyEntry{dst: dst, via: netip.MustParseAddr(labHops[1][j]), metric: standbyMetric}
	}
	for i := range s.entries {
		b := &s.entries[i]
		var row ip.MibIPforwardRow2
		row.Init()
		row.InterfaceLUID = s.id
		row.Protocol = ip.RouteProtocolNetMgmt
		row.Metric = b.metric
		row.ValidLifetime = standbyTTL
		row.PreferredLifetime = standbyTTL
		if e = row.DestinationPrefix.SetPrefix(b.dst); e == nil {
			e = row.NextHop.SetAddr(b.via)
		}
		if e == nil {
			e = row.Create()
		}
		if e != nil {
			return nil, errors.Join(fmt.Errorf("create standby %s: %w", b.dst, e), s.close())
		}
		b.owned = true
	}
	return s, nil
}

func (s *labStandby) current(b *standbyEntry) (*ip.MibIPforwardRow2, error) {
	row, e := s.id.Route(b.dst, b.via)
	if e != nil {
		return nil, e
	}
	if !b.owned || row.Metric != b.metric || row.Protocol != ip.RouteProtocolNetMgmt || row.Immortal || row.Publish || row.ValidLifetime > standbyTTL {
		return nil, fmt.Errorf("standby ownership changed for %s", b.dst)
	}
	return row, nil
}
func (s *labStandby) close() error {
	var result error
	for i := range s.entries {
		b := &s.entries[i]
		if !b.owned {
			continue
		}
		row, e := s.current(b)
		if e == nil {
			e = row.Delete()
		}
		if e != nil && !errors.Is(e, windows.ERROR_NOT_FOUND) {
			result = errors.Join(result, e)
		} else {
			b.owned = false
		}
	}
	return result
}

func probeHop(i, j int) bool {
	local := net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(labLinks[i][j]), 0))
	dst := net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(labHops[i][j]), 39092))
	c, e := net.DialUDP([]string{"udp4", "udp6"}[j], local, dst)
	if e != nil {
		return false
	}
	defer c.Close()
	if e = c.SetDeadline(time.Now().Add(350 * time.Millisecond)); e != nil {
		return false
	}
	if _, e = c.Write([]byte("ping")); e != nil {
		return false
	}
	var buf [8]byte
	n, e := c.Read(buf[:])
	return e == nil && string(buf[:n]) == "pong"
}

type linkResults [2][2]bool

// Keep route renewals and helper shutdown responsive during TCP timeouts.
func pollLinks(ctx context.Context, checker *health.Checker, round int) <-chan linkResults {
	done := make(chan linkResults, 1)
	go func() {
		type reply struct {
			i, j int
			ok   bool
		}
		replies := make(chan reply, 4)
		for i := range labLinks {
			for j := range labLinks[i] {
				go func() {
					if checker == nil {
						replies <- reply{i, j, probeHop(i, j)}
						return
					}
					source := netip.MustParseAddr(labLinks[i][j])
					targets := labweb.Sites(source.Is6())
					if round%2 == 0 {
						targets[0], targets[1] = targets[1], targets[0]
					}
					path := checkPath{Source: source, Gateway: netip.MustParseAddr(labHops[i][j])}
					r, e := path.probe(ctx, *checker, targets)
					if e == nil {
						fmt.Printf("HEALTH %d %s ok %s %s %d\n", round, source, r.Local, r.Host, r.Status)
					} else {
						fmt.Printf("HEALTH %d %s fail timeout=%t\n", round, source, errors.Is(e, context.DeadlineExceeded))
					}
					replies <- reply{i, j, e == nil}
				}()
			}
		}
		var ok linkResults
		for range 4 {
			r := <-replies
			ok[r.i][r.j] = r.ok
		}
		done <- ok
	}()
	return done
}

func (s *labStandby) apply(ok linkResults) error {
	for j := range s.entries {
		b := &s.entries[j]
		b.state.observe(ok[0][j], ok[1][j])
		metric := uint32(standbyMetric)
		if b.state.backup {
			metric = preferredMetric
		}
		row, e := s.current(b)
		if e != nil {
			return e
		}
		if b.metric == metric && row.ValidLifetime > standbyTTL/2 {
			continue
		}
		row.Metric = metric
		row.ValidLifetime = standbyTTL
		row.PreferredLifetime = standbyTTL
		if e = row.Set(); e != nil {
			return e
		}
		if metric != b.metric {
			fmt.Printf("AUTO %s metric=%d primary=%t backup=%t misses=%d hits=%d\n", b.dst, metric, ok[0][j], ok[1][j], b.state.misses, b.state.hits)
			b.metric = metric
		}
	}
	return nil
}
