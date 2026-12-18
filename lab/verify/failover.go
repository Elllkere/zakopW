package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

func verifyFailover(dir string) error {
	data, e := os.ReadFile(filepath.Join(dir, "serial.log"))
	if e != nil {
		return e
	}
	path := filepath.Join(dir, "ethernet.pcap")
	wire, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	obs, e := readPCAP(path)
	if e != nil {
		return e
	}
	if e = verifyCycles(wire); e != nil {
		return e
	}
	return compareFailover(string(data), obs)
}

func failoverCases() []hybridCase {
	var cases []hybridCase
	for _, phase := range []string{"primary", "switch", "stable", "return"} {
		for _, app := range []string{"selected", "direct"} {
			targets := []string{"203.0.113.21", "2001:db8:77::21"}
			if app == "direct" {
				targets = append(targets, "203.0.113.20", "2001:db8:77::20")
			}
			for i, dst := range targets {
				relay := ""
				if app == "selected" || i >= 2 {
					relay = dst
				}
				for _, mode := range []string{"tcp", "udp", "sendto"} {
					cases = append(cases, hybridCase{phase, app, mode, dst, relay})
				}
			}
		}
	}
	return cases
}
func compareFailover(log string, obs []observation) error {
	lines := strings.Split(log, "\n")
	var flows [][]string
	var events, changes []string
	var pid, first, second string
	var started bool
	var switched, returned, late, baseline, misses, success int
	var back4, back6 int
	echoes := map[string]bool{}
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
				return fmt.Errorf("bad links")
			}
			first = strings.TrimPrefix(f[2], "A=")
			second = strings.TrimPrefix(f[3], "B=")
		case "CUT":
			if len(f) < 4 || f[3] != "down" {
				return fmt.Errorf("cut missing")
			}
			events = append(events, "CUT "+f[2])
			started = f[2] == "auto"
		case "SAMPLE":
			if len(f) != 11 || f[8] != "A=20/20" {
				return fmt.Errorf("bad snapshot %s", line)
			}
			ms, err := strconv.Atoi(f[4])
			if err != nil {
				return err
			}
			if f[2] == "baseline" {
				if f[9] != "B=300/300" {
					return fmt.Errorf("baseline metric changed")
				}
				if f[3] == "down" {
					baseline++
				}
				continue
			}
			if pid == "" {
				pid = f[10]
			}
			if f[10] != pid {
				return fmt.Errorf("process restarted")
			}
			if !started {
				if f[7] != "AA" || f[9] != "B=300/300" {
					return fmt.Errorf("incorrect initial standby state")
				}
				continue
			}
			if f[3] == "up" {
				if (f[7] == "AA" || f[7] == "AB") && back4 == 0 {
					back4 = ms
				}
				if (f[7] == "AA" || f[7] == "BA") && back6 == 0 {
					back6 = ms
				}
			}
			if f[3] == "down" {
				if f[7] == "BB" && f[9] == "B=5/5" {
					if switched == 0 {
						switched = ms
					}
					late = ms
				} else if switched != 0 {
					return fmt.Errorf("premature return: %s", line)
				}
			} else if f[3] == "up" && f[7] == "AA" && f[9] == "B=300/300" {
				if returned == 0 {
					returned = ms
				}
			} else if returned != 0 {
				return fmt.Errorf("unstable return")
			}
		case "ECHO":
			if len(f) != 5 {
				return fmt.Errorf("bad echo")
			}
			if f[2] == "baseline" {
				if f[4] == "silent" {
					misses++
				} else {
					success++
				}
			} else {
				echoes[strings.Join(f[2:], " ")] = true
			}
		case "AUTO":
			changes = append(changes, strings.Join(f[2:], " "))
		case "LINK", "PASS", "END", "driver", "managed=0":
			events = append(events, strings.Join(f[1:], " "))
		}
	}
	if misses+success != 2*baseline {
		return fmt.Errorf("missing baseline probes")
	}
	for _, phase := range []string{"warm", "warm2", "backup", "final"} {
		hosts := []string{"203.0.113.21", "2001:db8:77::21"}
		if phase != "final" {
			hosts = append(hosts, "10.78.0.2", "fd78::2")
		}
		for _, host := range hosts {
			if !echoes[phase+" "+host+" pong"] {
				return fmt.Errorf("missing %s echo %s", phase, host)
			}
		}
	}
	if !echoes["silent 10.77.0.2 silent"] || !echoes["silent fd77::2 silent"] {
		return fmt.Errorf("missing primary failure probes")
	}
	expected := []string{"LINK baseline " + first, "CUT baseline", "LINK primary " + first, "CUT auto", "LINK switch " + second, "LINK stable " + second, "LINK return " + first, "managed=0 prefixes=", "PASS FAILOVER", "driver stop=0", "END HYBRID"}
	if first == second || !slices.Equal(events, expected) || baseline < 10 || switched <= 0 || late < 21000 || returned < 26000 {
		return fmt.Errorf("incomplete transitions %v switch=%d late=%d return=%d", events, switched, late, returned)
	}
	for _, p := range []string{"0.0.0.0/0", "::/0"} {
		if !slices.Contains(changes, p+" metric=5 primary=false backup=true misses=3 hits=0") || !slices.Contains(changes, p+" metric=300 primary=true backup=true misses=0 hits=3") {
			return fmt.Errorf("invalid health decisions %v", changes)
		}
	}
	if len(changes) != 4 {
		return fmt.Errorf("unexpected number of changes %d", len(changes))
	}
	tun, e := captures(lines)
	if e != nil {
		return e
	}
	fmt.Printf("baseline probes silent=%d answered=%d both_on_backup_ms=%d back4_ms=%d back6_ms=%d\n", misses, success, switched, back4-26000, back6-26000)
	return compareFlows(failoverCases(), flows, tun, obs, true)
}

// The two 'down 0' replies mark the independent fault injections. Check
// reachability on the receive side as well as the outgoing test frames.
func verifyCycles(wire []byte) error {
	if len(wire) < 24 {
		return fmt.Errorf("truncated capture")
	}
	b := wire[24:]
	le := binary.LittleEndian
	var start uint64
	var cuts, restores int
	var responses [2]int
	for len(b) > 0 {
		if len(b) < 16 {
			return fmt.Errorf("truncated record")
		}
		size := int(le.Uint32(b[8:]))
		if size < 14 || size > len(b)-16 {
			return fmt.Errorf("frame length")
		}
		us := uint64(le.Uint32(b))*1000000 + uint64(le.Uint32(b[4:]))
		f := b[16 : 16+size]
		b = b[16+size:]
		if f[3] != 0x77 && f[3] != 0x78 || f[5] != 0x10 {
			continue
		}
		o, d, _ := transport(f)
		if o.protocol == "" {
			continue
		}
		if o.local.String() == "10.77.0.53:39092" {
			if strings.HasPrefix(string(d), "down ") && start == 0 {
				start = us
				cuts++
			}
			if strings.HasPrefix(string(d), "up ") && start != 0 {
				if us < start+25900000 {
					return fmt.Errorf("short outage")
				}
				start = 0
				restores++
			}
			continue
		}
		if start == 0 || us <= start+100000 || us >= start+25900000 {
			continue
		}
		switch o.local.Addr().String() {
		case "10.77.0.2", "fd77::2":
			return fmt.Errorf("primary gateway replied during failure")
		case "203.0.113.2", "203.0.113.21", "2001:db8:77::21":
			if f[3] != 0x78 || cuts < 1 || cuts > 2 {
				return fmt.Errorf("unexpected WAN receive path")
			}
			responses[cuts-1]++
		}
	}
	if cuts != 2 || restores != 2 || responses[1] < 36 {
		return fmt.Errorf("fault cycles %d/%d backup replies %v", cuts, restores, responses)
	}
	fmt.Printf("WAN reply frames via standby baseline=%d automatic=%d\n", responses[0], responses[1])
	return nil
}
