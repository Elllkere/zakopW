package main

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

func verifyRules(dir string) error {
	data, e := os.ReadFile(filepath.Join(dir, "serial.log"))
	if e != nil {
		return e
	}
	obs, e := readPCAP(filepath.Join(dir, "ethernet.pcap"))
	if e != nil {
		return e
	}
	return compareRules(string(data), obs)
}

func compareRules(log string, obs []observation) error {
	lines := strings.Split(log, "\n")
	tun, e := captures(lines)
	if e != nil {
		return e
	}
	var flows [][]string
	var events []string
	var session, phase string
	names := map[string]string{}
	blocks := map[string]int{}
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch f[1] {
		case "LIVE":
			if len(f) != 5 || len(strings.Split(f[3], "/")) != 4 {
				return fmt.Errorf("invalid session")
			}
			if session == "" {
				session = f[3]
			}
			if session != f[3] {
				return fmt.Errorf("process restarted")
			}
			phase = f[2]
			events = append(events, phase+" "+f[4])
		case "LOOKUP":
			if len(f) != 5 || names[f[2]+"/"+f[3]] != "" {
				return fmt.Errorf("bad lookup")
			}
			names[f[2]+"/"+f[3]] = f[4]
		case "FLOW":
			if len(f) < 6 || f[2] != phase {
				return fmt.Errorf("unexpected phase %s", line)
			}
			flows = append(flows, f)
		case "BLOCK":
			if len(f) != 5 || (f[4] != "code=10013" && !(f[2] == "Udp" && f[4] == "code=10060")) {
				return fmt.Errorf("unexpected guard %s", line)
			}
			blocks[phase+" "+f[2]+" "+f[3]]++
		case "changed", "empty", "restored", "apps", "ips", "domains":
			if len(f) < 7 || f[2] != "UPDATED" {
				return fmt.Errorf("missing update")
			}
			events = append(events, strings.Join(f[1:6], " "))
		case "REJECT", "PASS", "driver", "END", "managed=0":
			events = append(events, strings.Join(f[1:], " "))
		case "FAILED":
			return fmt.Errorf("guest failed %s", line)
		}
	}
	expected := []string{"initial names=1", "changed UPDATED apps=2 domains=1 routes=4", "changed names=2", "REJECT missing", "rejected names=2", "empty UPDATED apps=0 domains=0 routes=2", "empty names=0", "restored UPDATED apps=2 domains=1 routes=4", "restored names=1", "managed=0 prefixes=", "PASS LIVE", "driver stop=0", "END HYBRID"}
	stages := []string{"initial", "changed", "rejected", "empty", "restored"}
	extended := strings.Contains(log, " apps UPDATED ")
	if extended {
		expected = slices.Insert(expected, len(expected)-4, "apps UPDATED apps=1 domains=1 routes=4", "apps names=1", "ips UPDATED apps=1 domains=1 routes=4", "ips names=1", "domains UPDATED apps=1 domains=1 routes=4", "domains names=2")
		stages = append(stages, "apps", "ips", "domains")
	}
	if !slices.Equal(events, expected) {
		return fmt.Errorf("events %v", events)
	}
	for _, stage := range []string{"initial", "empty"} {
		for _, proto := range []string{"Tcp", "Udp"} {
			for _, ip := range []string{"203.0.113.21", "2001:db8:77::21"} {
				if blocks[stage+" "+proto+" "+ip] != 1 {
					return fmt.Errorf("missing source guard")
				}
			}
		}
	}
	const real = "10.77.0.21,fd77::21"
	if names["after/voice"] != real {
		return fmt.Errorf("DNS not restored")
	}
	var cases []hybridCase
	var firstSockets [2]netip.AddrPort
	for _, stage := range stages {
		moved := stage == "changed" || stage == "rejected"
		single := stage == "apps" || stage == "ips" || stage == "domains"
		newIP := moved || stage == "ips" || stage == "domains"
		newDomain := moved || stage == "domains"
		empty := stage == "empty"
		ips := []string{"203.0.113.20", "2001:db8:77::20", "203.0.113.21", "2001:db8:77::21"}
		var domains []string
		for _, label := range []string{"voice", "cdn", "a.cdn"} {
			answer := names[stage+"/"+label]
			if empty || (label == "voice") == newDomain {
				if answer != real {
					return fmt.Errorf("unexpected address %s/%s %s", stage, label, answer)
				}
				continue
			}
			pair := strings.Split(answer, ",")
			if len(pair) != 2 {
				return fmt.Errorf("bad DNS result")
			}
			for i, pool := range []string{"192.0.2.0/24", "2001:2::/48"} {
				a, e := netip.ParseAddr(pair[i])
				if e != nil || !netip.MustParsePrefix(pool).Contains(a) || slices.Contains(ips, pair[i]) {
					return fmt.Errorf("invalid FakeIP")
				}
				ips = append(ips, pair[i])
				domains = append(domains, label+".example.test")
			}
		}
		for _, app := range []string{"selected", "second", "direct"} {
			selected := !empty && (app == "second" || !single && (app == "direct") == moved)
			for i, ip := range ips {
				relay := ""
				if i >= 4 {
					relay = domains[i-4]
				} else if selected || !empty && (i >= 2) == newIP {
					relay = ip
				}
				for _, mode := range []string{"tcp", "udp", "sendto"} {
					cases = append(cases, hybridCase{stage, app, mode, ip, relay})
				}
			}
		}
		if extended && (stage == "changed" || stage == "domains") {
			for j := range 2 {
				ip, app, target := ips[2+j], "selected", ips[2+j]
				if stage == "domains" {
					ip, app, target = ips[len(ips)-2+j], "direct", "a.cdn.example.test"
				}
				if len(obs) <= len(cases) || len(flows) <= len(cases) || !strings.HasSuffix(flows[len(cases)][5], ":38291") {
					return fmt.Errorf("no UDP reuse probe in %s", stage)
				}
				packet := obs[len(cases)]
				if stage == "changed" {
					firstSockets[j] = packet.local
				} else if packet.local == firstSockets[j] {
					return fmt.Errorf("shared UDP association across destinations")
				}
				fmt.Printf("%s UDP 38291 -> %s via %s target=%s frame=%d\n", stage, ip, packet.local, packet.target, packet.frame)
				cases = append(cases, hybridCase{stage, app, "sendto", ip, target})
			}
		}
	}
	fmt.Printf("unchanged PIDs=%s phases=%d guard checks=8 reuse=%t\n", session, len(stages), extended)
	return checkPaths(cases, flows, tun, obs, livePeer)
}
