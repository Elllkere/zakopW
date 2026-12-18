package main

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

type hybridCase struct {
	phase, app, mode, dst, target string
}

func hybridCases(fake []string) []hybridCase {
	other := []string{"203.0.113.21", "2001:db8:77::21"}
	ips := []string{"203.0.113.20", "2001:db8:77::20"}
	all := append(other, ips...)
	var cases []hybridCase
	add := func(phase, app string, targets []string, via bool) {
		for _, dst := range targets {
			target := ""
			if via {
				target = dst
			}
			if dst == fake[0] || dst == fake[1] {
				target = "voice.example.test"
			}
			for _, mode := range []string{"tcp", "udp", "sendto"} {
				cases = append(cases, hybridCase{phase, app, mode, dst, target})
			}
		}
	}
	add("before", "selected", all, false)
	for _, app := range []string{"direct", "selected"} {
		add("active", app, other, app == "selected")
		add("active", app, ips, true)
		add("active", app, fake, true)
	}
	add("eof", "selected", other, false)
	add("expired", "selected", ips, false)
	add("restart", "selected", other, true)
	add("restart", "direct", other, false)
	add("after", "selected", all, false)
	add("coreoff", "selected", all, false)
	return cases
}

func verifyHybrid(dir string) error {
	data, e := os.ReadFile(filepath.Join(dir, "serial.log"))
	if e != nil {
		return e
	}
	obs, e := readPCAP(filepath.Join(dir, "ethernet.pcap"))
	if e != nil {
		return e
	}
	return compareHybrid(string(data), obs)
}

func compareHybrid(log string, obs []observation) error {
	lines := strings.Split(log, "\n")
	tun, e := captures(lines)
	if e != nil {
		return e
	}
	var flows [][]string
	var fake []string
	var events []string
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch f[1] {
		case "FLOW":
			flows = append(flows, f)
		case "DNS":
			if len(f) != 4 {
				return fmt.Errorf("invalid DNS record")
			}
			fake = append(fake, f[3])
		case "managed=0", "managed=6":
			if len(f) != 3 || !strings.HasPrefix(f[2], "prefixes=") {
				return fmt.Errorf("invalid route record")
			}
			prefixes := strings.Split(strings.TrimPrefix(f[2], "prefixes="), ",")
			slices.Sort(prefixes)
			events = append(events, f[1]+" "+strings.Join(prefixes, ","))
		case "BLOCK":
			if len(f) != 5 || (f[4] != "code=10013" && !(f[2] == "Udp" && f[4] == "code=10060")) {
				return fmt.Errorf("invalid guard record")
			}
			events = append(events, strings.Join(f[1:4], " "))
		case "controller", "helper", "core", "PASS", "END", "driver", "guard":
			events = append(events, strings.Join(f[1:], " "))
		case "FAILED":
			return fmt.Errorf("guest failure: %s", line)
		}
	}
	if len(fake) != 2 {
		return fmt.Errorf("missing FakeIP pair")
	}
	for i, p := range []string{"192.0.2.0/24", "2001:2::/48"} {
		a, e := netip.ParseAddr(fake[i])
		if e != nil || !netip.MustParsePrefix(p).Contains(a) {
			return fmt.Errorf("unexpected FakeIP %s", fake[i])
		}
	}
	active := "managed=6 0.0.0.0/0,192.0.2.0/24,2001:2::/48,2001:db8:77::20/128,203.0.113.20/32,::/0"
	clean := "managed=0 "
	expected := []string{clean, active, active, "controller killed", "guard retained", clean, "guard expired", active, "helper killed", clean,
		active, "BLOCK Tcp 203.0.113.21", "BLOCK Udp 203.0.113.21", "BLOCK Tcp 2001:db8:77::21", "BLOCK Udp 2001:db8:77::21", "core killed", clean}
	expected = append(expected, "PASS HYBRID", "driver stop=0", "END HYBRID")
	if !slices.Equal(events, expected) {
		return fmt.Errorf("unexpected route or cleanup events %v", events)
	}
	cases := hybridCases(fake)
	return compareFlows(cases, flows, tun, obs, false)
}

func compareFlows(cases []hybridCase, flows [][]string, tun []capture, obs []observation, handover bool) error {
	mode := localPeer
	if handover {
		mode = switchPeer
	}
	return checkPaths(cases, flows, tun, obs, mode)
}

type pathMode int

const (
	localPeer pathMode = iota
	switchPeer
	outagePeer
	livePeer
	lifecyclePeer
	profilePeer
)

func checkPaths(cases []hybridCase, flows [][]string, tun []capture, obs []observation, mode pathMode) error {
	handover := mode == switchPeer
	relay := netip.MustParseAddrPort("10.77.0.2:1080")
	detail := "blocked=4"
	if mode == lifecyclePeer {
		detail = "lifecycle"
	}
	if mode == livePeer {
		relay = netip.MustParseAddrPort("203.0.113.2:1080")
		detail = "live rules"
	}
	if handover {
		relay = netip.MustParseAddrPort("203.0.113.2:1080")
		detail = "links=2"
	}
	if mode == outagePeer {
		relay = netip.MustParseAddrPort("203.0.113.2:1080")
		detail = "tracked=8"
	}
	if len(flows) != len(cases) || len(obs) != len(cases) {
		return fmt.Errorf("guest=%d wire=%d expected=%d", len(flows), len(obs), len(cases))
	}
	captured := 0
	// A UDP tuple can be allocated again while sing-box still has its
	// association. Require the exact same TUN endpoints and SOCKS socket.
	associations := map[capture]netip.AddrPort{}
	reused := 0
	for i, test := range cases {
		if mode == profilePeer {
			detail = "profiles"
			if test.phase == "first" {
				relay = netip.MustParseAddrPort("10.77.0.2:1080")
			} else {
				relay = netip.MustParseAddrPort("203.0.113.2:1080")
			}
		}
		f, o := flows[i], obs[i]
		if len(f) != 9 || f[2] != test.phase || f[3] != test.app || f[4] != test.mode || f[8] != "error=<nil>" {
			return fmt.Errorf("probe %d unexpected guest record %v", i+1, f)
		}
		local, e := netip.ParseAddrPort(strings.TrimPrefix(f[5], "local="))
		if e != nil {
			return e
		}
		dst := netip.AddrPortFrom(netip.MustParseAddr(test.dst), 39091)
		proto := test.mode
		if proto == "sendto" {
			proto = "udp"
		}
		ok := o.protocol == proto && f[6] == "remote="+dst.String()
		if test.target == "" {
			ok = ok && o.remote == dst && o.local.Port() == local.Port() && (local.Addr().IsUnspecified() || local == o.local)
		} else {
			src := "172.31.254.1"
			if dst.Addr().Is6() {
				src = "fd73:616b:6f70::1"
			}
			c := capture{src: netip.AddrPortFrom(netip.MustParseAddr(src), local.Port()), dst: dst.String(), proto: proto}
			if captured < len(tun) && tun[captured] == c {
				captured++
				if proto == "udp" {
					associations[c] = o.local
				}
			} else if (handover || mode == livePeer) && proto == "udp" && associations[c] == o.local && o.local.IsValid() {
				reused++
			} else {
				return fmt.Errorf("missing TUN record %d: %+v", i+1, c)
			}
			ok = ok && (local.Addr().IsUnspecified() || local == c.src) && o.target == test.target && o.remote == relay
		}
		link := byte(0x77)
		if handover && slices.Contains([]string{"switch", "moved", "stable", "restart", "restored", "v6only"}, test.phase) {
			link = 0x78
		}
		// Destinations on A's local segment stay on A even when B is
		// preferred for off-link traffic.
		if test.target == "" && (test.dst == "10.77.0.21" || test.dst == "fd77::21") {
			link = 0x77
		}
		wire := fmt.Sprintf("10.%x.0.10", link)
		if o.remote.Addr().Is6() {
			wire = fmt.Sprintf("fd%x::10", link)
		}
		if !ok || o.link != link || o.local.Addr().String() != wire {
			return fmt.Errorf("mismatch probe %d %+v frame %d %v -> %v target=%s", i+1, test, o.frame, o.local, o.remote, o.target)
		}
	}
	if len(tun) != captured {
		return fmt.Errorf("unexpected TUN entries: %d", len(tun)-captured)
	}
	if handover {
		detail += fmt.Sprintf(" reusedUDP=%d", reused)
	}
	fmt.Printf("PASS guest=%d wire=%d direct=%d tun=%d %s\n", len(flows), len(obs), len(flows)-captured-reused, captured+reused, detail)
	return nil
}
