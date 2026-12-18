package main

import (
	"encoding/binary"
	"fmt"
	dns "golang.org/x/net/dns/dnsmessage"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

func verifySystemDNS(dir string) error {
	b, e := os.ReadFile(filepath.Join(dir, "serial.log"))
	if e != nil {
		return e
	}
	obs, e := readPCAP(filepath.Join(dir, "ethernet.pcap"))
	if e != nil {
		return e
	}
	wire, e := os.ReadFile(filepath.Join(dir, "ethernet.pcap"))
	if e != nil {
		return e
	}
	if e = verifyDNSWire(wire, obs); e != nil {
		return e
	}
	return compareSystemDNS(string(b), obs)
}

func compareSystemDNS(log string, obs []observation) error {
	lines := strings.Split(log, "\n")
	tun, e := captures(lines)
	if e != nil {
		return e
	}
	var flows [][]string
	var events []string
	var session string
	lookups := map[string]string{}
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch f[1] {
		case "LOOKUP":
			if len(f) != 5 || lookups[f[2]+"/"+f[3]] != "" {
				return fmt.Errorf("invalid lookup %s", line)
			}
			lookups[f[2]+"/"+f[3]] = f[4]
		case "SESSION":
			if len(f) != 4 {
				return fmt.Errorf("bad session")
			}
			if session == "" {
				session = f[3]
			}
			if session != f[3] {
				return fmt.Errorf("component restarted")
			}
			events = append(events, f[2])
		case "first", "second":
			if strings.HasSuffix(line, "NRPT READY 4") {
				events = append(events, f[1])
			}
		case "managed=0", "managed=6":
			events = append(events, f[1])
		case "FLOW":
			flows = append(flows, f)
		case "controller", "PASS", "driver", "END":
			events = append(events, strings.Join(f[1:], " "))
		case "FAILED":
			return fmt.Errorf("guest failed %s", line)
		}
	}
	if !slices.Equal(events, []string{"first", "managed=6", "primary", "switch", "return", "controller killed", "managed=0", "second", "managed=6", "managed=0", "PASS SYSTEMDNS", "driver stop=0", "END HYBRID"}) {
		return fmt.Errorf("unexpected events %v", events)
	}
	const real = "10.77.0.21,fd77::21"
	for _, phase := range []string{"before", "crash", "after"} {
		if lookups[phase+"/voice"] != real {
			return fmt.Errorf("DNS was not restored %s", phase)
		}
	}
	var cases []hybridCase
	for _, phase := range []string{"primary", "switch", "return", "restart"} {
		labels := []string{"voice", "a.games", "cdn", "a.cdn"}
		if phase == "restart" {
			labels = labels[:1]
		}
		var fake []string
		for _, label := range labels {
			ips := strings.Split(lookups[phase+"/"+label], ",")
			if len(ips) != 2 {
				return fmt.Errorf("missing dual DNS %s/%s", phase, label)
			}
			for i, pool := range []string{"192.0.2.0/24", "2001:2::/48"} {
				a, err := netip.ParseAddr(ips[i])
				if err != nil || !netip.MustParsePrefix(pool).Contains(a) || slices.Contains(fake, ips[i]) {
					return fmt.Errorf("invalid or shared FakeIP %v", ips)
				}
				fake = append(fake, ips[i])
			}
		}
		if phase == "restart" {
			continue
		}
		for _, key := range []string{"control", "child.voice", "games"} {
			if lookups[phase+"/"+key] != real {
				return fmt.Errorf("unexpected capture %s/%s", phase, key)
			}
		}
		targets := []string{"203.0.113.21", "2001:db8:77::21", "203.0.113.20", "2001:db8:77::20"}
		mixed := strings.Split(lookups[phase+"/mixed"], ",")
		slices.Sort(mixed)
		expected := slices.Clone(targets)
		slices.Sort(expected)
		if !slices.Equal(expected, mixed) {
			return fmt.Errorf("CNAME addresses changed %s", phase)
		}
		for _, app := range []string{"direct", "selected"} {
			for i, dst := range append(targets, fake...) {
				relay := dst
				if i < 2 && app == "direct" {
					relay = ""
				}
				if i >= 4 {
					relay = labels[(i-4)/2] + ".example.test"
				}
				for _, mode := range []string{"tcp", "udp", "sendto"} {
					cases = append(cases, hybridCase{phase, app, mode, dst, relay})
				}
			}
		}
		for _, dst := range []string{"10.77.0.21", "fd77::21"} {
			for _, mode := range []string{"tcp", "udp", "sendto"} {
				cases = append(cases, hybridCase{phase, "direct", mode, dst, ""})
			}
		}
	}
	fmt.Printf("Windows DNS lookups=%d session=%s\n", len(lookups), session)
	return compareFlows(cases, flows, tun, obs, true)
}

// Inspect upstream DNS responses independently from what the Windows client
// returned. Voice is resolved upstream only outside the active test period.
func verifyDNSWire(b []byte, obs []observation) error {
	if len(b) < 24 || len(obs) == 0 {
		return fmt.Errorf("no DNS trace")
	}
	b = b[24:]
	counts := map[dns.Type]int{}
	for frame := 1; len(b) > 0; frame++ {
		if len(b) < 16 {
			return fmt.Errorf("short pcap header")
		}
		n := int(binary.LittleEndian.Uint32(b[8:]))
		if n < 14 || n > len(b)-16 {
			return fmt.Errorf("bad frame")
		}
		o, d, _ := transport(b[16 : 16+n])
		b = b[16+n:]
		if o.protocol != "udp" || o.local.String() != "10.77.0.53:53" {
			continue
		}
		var m dns.Message
		if m.Unpack(d) != nil || !m.Response || len(m.Questions) != 1 {
			continue
		}
		q := m.Questions[0]
		if q.Type != dns.TypeA && q.Type != dns.TypeAAAA {
			continue
		}
		switch strings.ToLower(q.Name.String()) {
		case "voice.example.test.":
			if frame > obs[0].frame && frame < obs[len(obs)-1].frame {
				return fmt.Errorf("selected DNS on wire frame %d", frame)
			}
		case "a.games.example.test.", "cdn.example.test.", "a.cdn.example.test.":
			return fmt.Errorf("selected DNS on wire frame %d", frame)
		case "mixed.example.test.":
			if len(m.Answers) != 3 || m.Answers[0].Header.Type != dns.TypeCNAME {
				return fmt.Errorf("bad CNAME chain")
			}
			alias := m.Answers[0].Body.(*dns.CNAMEResource).CNAME
			for _, rr := range m.Answers[1:] {
				if rr.Header.Name != alias || rr.Header.Type != q.Type {
					return fmt.Errorf("bad CNAME target")
				}
			}
			counts[q.Type]++
		}
	}
	if counts[dns.TypeA] < 2 || counts[dns.TypeAAAA] < 2 {
		return fmt.Errorf("fresh lookups missing %v", counts)
	}
	fmt.Printf("CNAME responses A=%d AAAA=%d\n", counts[dns.TypeA], counts[dns.TypeAAAA])
	return nil
}
