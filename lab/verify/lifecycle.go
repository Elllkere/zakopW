package main

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

func verifyLifecycle(dir string) error {
	return verifySession(dir, lifecyclePeer)
}
func verifyProfiles(dir string) error {
	return verifySession(dir, profilePeer)
}
func verifySession(dir string, mode pathMode) error {
	data, e := os.ReadFile(filepath.Join(dir, "serial.log"))
	if e != nil {
		return e
	}
	obs, e := readPCAP(filepath.Join(dir, "ethernet.pcap"))
	if e != nil {
		return e
	}
	return compareSession(string(data), obs, mode)
}

func compareLifecycle(log string, obs []observation) error {
	return compareSession(log, obs, lifecyclePeer)
}
func compareSession(log string, obs []observation, mode pathMode) error {
	lines := strings.Split(log, "\n")
	tun, e := captures(lines)
	if e != nil {
		return e
	}
	var events []string
	var flows [][]string
	var cases []hybridCase
	var client, first, core string
	other := []string{"203.0.113.21", "2001:db8:77::21"}
	add := func(stage, app string, targets []string, via bool) {
		for _, ip := range targets {
			target := ""
			if via {
				target = ip
			}
			if strings.HasPrefix(ip, "192.0.2.") || strings.HasPrefix(ip, "2001:2:") {
				target = "voice.example.test"
			}
			for _, mode := range []string{"tcp", "udp", "sendto"} {
				cases = append(cases, hybridCase{stage, app, mode, ip, target})
			}
		}
	}
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch f[1] {
		case "CLIENT":
			if len(f) < 5 {
				return fmt.Errorf("truncated reply")
			}
			if f[4] == "ready" {
				if first == "" {
					first = f[2]
				} else if first == f[2] {
					return fmt.Errorf("missing restart")
				}
				client = f[2]
			}
			if f[2] != client {
				return fmt.Errorf("controller restarted during session")
			}
			if f[3] == "OK" || f[3] == "ERROR" {
				if len(f) < 7 {
					return fmt.Errorf("truncated response")
				}
				events = append(events, strings.Join(f[3:7], " "))
			}
		case "ACTIVE":
			if len(f) != 5 {
				return fmt.Errorf("invalid activation")
			}
			ids := strings.Split(f[3], "/")
			if len(ids) != 4 || ids[0] != client || ids[1] == core || slices.Contains(ids, "") {
				return fmt.Errorf("incorrect component lifetime")
			}
			core = ids[1]
			fake := strings.Split(f[4], ",")
			if len(fake) != 2 || !strings.HasPrefix(fake[0], "192.0.2.") || !strings.HasPrefix(fake[1], "2001:2:") {
				return fmt.Errorf("no FakeIP")
			}
			for _, ip := range fake {
				if _, e := netip.ParseAddr(ip); e != nil {
					return e
				}
			}
			add(f[2], "direct", other, false)
			add(f[2], "direct", []string{"203.0.113.20", "2001:db8:77::20"}, true)
			add(f[2], "direct", fake, true)
			add(f[2], "selected", other, true)
			events = append(events, "ACTIVE "+f[2])
		case "CLEAN":
			if len(f) != 3 {
				return fmt.Errorf("invalid cleanup")
			}
			add(f[2], "selected", other, false)
			events = append(events, "CLEAN "+f[2])
		case "CRASH", "PASS", "driver", "END", "PROFILE":
			events = append(events, strings.Join(f[1:], " "))
		case "FLOW":
			flows = append(flows, f)
		case "FAILED", "ERROR":
			return fmt.Errorf("guest error: %s", line)
		}
	}
	expected := []string{"OK ready disconnected 0", "CLEAN before", "OK connect connected 1", "ACTIVE first", "ERROR reload connected 1", "OK reload connected 2", "ACTIVE reload", "OK disconnect disconnected 2", "CLEAN stopped", "OK connect connected 3", "ACTIVE crash", "CRASH stale rule confirmed", "OK ready disconnected 0", "CLEAN recovered", "OK connect connected 1", "ACTIVE restart", "OK quit disconnected 1", "CLEAN after", "PASS LIFECYCLE", "driver stop=0", "END HYBRID"}
	if mode == profilePeer {
		expected = slices.Insert(expected, 5, "PROFILE replace Beta")
		expected = slices.Insert(expected, len(expected)-3, "PROFILE preserved rules")
		expected = slices.Insert(expected, 0, "PROFILE first Alpha")
	}
	if !slices.Equal(events, expected) {
		return fmt.Errorf("unexpected lifecycle: %v", events)
	}
	return checkPaths(cases, flows, tun, obs, mode)
}
