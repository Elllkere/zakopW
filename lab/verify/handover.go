package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

func handoverCases() []hybridCase {
	other := []string{"203.0.113.21", "2001:db8:77::21"}
	match := []string{"203.0.113.20", "2001:db8:77::20"}
	var cases []hybridCase
	add := func(phase, app string, dsts []string, via, burst bool) {
		modes := []string{"tcp", "udp", "sendto"}
		if burst {
			modes = modes[1:]
		}
		for _, dst := range dsts {
			target := ""
			if via {
				target = dst
			}
			for _, mode := range modes {
				cases = append(cases, hybridCase{phase, app, mode, dst, target})
			}
		}
	}
	burst := func(phase string) {
		for i := 0; i < 12; i++ {
			add(phase, "selected", []string{other[1], other[0]}, true, true)
			add(phase, "direct", []string{match[1], match[0]}, true, true)
		}
	}
	series := func(phase string) {
		add(phase, "selected", other, true, false)
		add(phase, "direct", other, false, false)
		add(phase, "direct", match, true, false)
	}
	add("before", "selected", other, false, false)
	burst("start")
	series("primary")
	series("switch")
	burst("moved")
	series("stable")
	series("return")
	add("v4only", "selected", []string{other[0], match[0]}, false, false)
	add("local", "direct", []string{"10.77.0.21", "fd77::21"}, false, false)
	burst("restart")
	series("restored")
	add("v6only", "selected", []string{other[1], match[1]}, false, false)
	return cases
}

func verifyHandover(dir string) error {
	data, e := os.ReadFile(filepath.Join(dir, "serial.log"))
	if e != nil {
		return e
	}
	obs, e := readPCAP(filepath.Join(dir, "ethernet.pcap"))
	if e != nil {
		return e
	}
	return compareHandover(string(data), obs)
}

func compareHandover(data string, obs []observation) error {
	lines := strings.Split(data, "\n")
	var flows [][]string
	var events []string
	var first, second string
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch f[1] {
		case "FLOW":
			flows = append(flows, f)
		case "FAILED":
			return fmt.Errorf("guest failed %s", line)
		case "LINKS":
			if len(f) != 4 {
				return fmt.Errorf("invalid links")
			}
			first = strings.TrimPrefix(f[2], "A=")
			second = strings.TrimPrefix(f[3], "B=")
		case "LOSS":
			if len(f) != 4 {
				return fmt.Errorf("invalid loss marker")
			}
			ms, err := strconv.Atoi(strings.TrimPrefix(f[3], "ms="))
			if err != nil || ms < 0 || ms > 3000 {
				return fmt.Errorf("delayed cleanup: %s", line)
			}
			events = append(events, "LOSS "+f[2])
		case "LINK", "PASS", "END", "REFUSED", "driver":
			events = append(events, strings.Join(f[1:], " "))
		}
	}
	expected := []string{"LINK before " + first, "LINK switch " + second, "LINK return " + first, "LOSS v6", "REFUSED missing-v6", "LINK restore " + second, "LOSS v4", "PASS HANDOVER", "driver stop=0", "END HYBRID"}
	if first == second || !slices.Equal(events, expected) {
		return fmt.Errorf("invalid events %v", events)
	}
	for _, mark := range []string{"first.err network changed: no preferred direct route for ::/0", "second.err network changed: no preferred direct route for 0.0.0.0/0", "missing.err no preferred direct route for ::/0"} {
		if !strings.Contains(data, mark) {
			return fmt.Errorf("missing route diagnostic %s", mark)
		}
	}
	tun, e := captures(lines)
	if e != nil {
		return e
	}
	return compareFlows(handoverCases(), flows, tun, obs, true)
}
