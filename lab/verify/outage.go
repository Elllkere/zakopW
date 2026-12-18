package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

func verifyOutage(dir string) error {
	data, e := os.ReadFile(filepath.Join(dir, "serial.log"))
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
	if e = verifySilence(wire); e != nil {
		return e
	}
	return compareOutage(string(data), obs)
}

// Independently check the receive direction. Peer control replies are on
// the same LAN; only the gateway and off-link destinations should disappear.
func verifySilence(wire []byte) error {
	if len(wire) < 24 {
		return fmt.Errorf("truncated capture")
	}
	b := wire[24:]
	le := binary.LittleEndian
	var down, up uint64
	var lan, states int
	mac := []byte{0x52, 0x54, 0, 0x77, 0, 0x10}
	for len(b) > 0 {
		if len(b) < 16 {
			return fmt.Errorf("short pcap record")
		}
		size := int(le.Uint32(b[8:]))
		if size < 14 || size > len(b)-16 {
			return fmt.Errorf("invalid pcap size")
		}
		us := uint64(le.Uint32(b))*1000000 + uint64(le.Uint32(b[4:]))
		f := b[16 : 16+size]
		b = b[16+size:]
		if !bytes.Equal(f[:6], mac) {
			continue
		}
		o, data, _ := transport(f)
		if o.protocol == "" {
			continue
		}
		if o.local == netip.MustParseAddrPort("10.77.0.53:39092") && o.protocol == "udp" {
			if bytes.HasPrefix(data, []byte("down ")) {
				if down == 0 {
					down = us
				}
				states++
			}
			if bytes.HasPrefix(data, []byte("up ")) && up == 0 {
				up = us
			}
			continue
		}
		// Avoid timing ambiguity at the two boundaries of a 26s interval.
		if down == 0 || us <= down+100000 || us >= down+25900000 {
			continue
		}
		switch o.local.Addr().String() {
		case "10.77.0.21", "fd77::21":
			if bytes.Equal(data, []byte("zakopw-probe/1")) {
				lan++
			}
		case "203.0.113.2", "203.0.113.20", "203.0.113.21", "2001:db8:77::20", "2001:db8:77::21", "10.77.0.2", "fd77::2":
			return fmt.Errorf("unexpected gateway reply during fault: %v", o.local)
		}
	}
	if down == 0 || up < down+25900000 || states < 15 || lan < 6 {
		return fmt.Errorf("insufficient outage evidence down=%d up=%d states=%d lan=%d", down, up, states, lan)
	}
	return nil
}

func compareOutage(log string, obs []observation) error {
	lines := strings.Split(log, "\n")
	var flows [][]string
	var events []string
	var snapshot string
	var downSamples, lastDown, upSamples, successfulExits int
	opened := map[string]string{}
	resumed := map[string]int{}
	lost := map[string]bool{}
	replaced := map[string]netip.AddrPort{}
	missed := map[string]int{}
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
		case "STATE":
			if len(f) < 8 {
				return fmt.Errorf("bad snapshot %s", line)
			}
			attrs := strings.Join(f[len(f)-5:], " ")
			if f[2] == "ready" {
				if snapshot != "" || !strings.Contains(attrs, "v4=10.77.0.2/") || !strings.Contains(attrs, "v6=fd77::2/") || !strings.Contains(attrs, "tun=6 pid=") {
					return fmt.Errorf("bad initial routes")
				}
				snapshot = attrs
				continue
			}
			if snapshot != attrs || len(f) != 11 {
				return fmt.Errorf("route or PID change: %s", line)
			}
			ms, err := strconv.Atoi(f[3])
			v4, _ := strconv.Atoi(f[4])
			v6, _ := strconv.Atoi(f[5])
			if err != nil || v4 <= 0 || v6 <= 0 {
				return fmt.Errorf("missing drops")
			}
			if f[2] == "down" && ms < 26000 && ms > lastDown && upSamples == 0 {
				downSamples++
				lastDown = ms
			} else if f[2] == "up" && ms >= 26000 {
				upSamples++
			} else {
				return fmt.Errorf("bad fault timeline %s", line)
			}
		case "WATCH_EXIT":
			if len(f) != 4 || f[3] != "0" {
				return fmt.Errorf("watcher exit: %s", line)
			}
			successfulExits++
		case "WATCH":
			if len(f) < 4 {
				return fmt.Errorf("bad watcher record")
			}
			switch f[3] {
			case "READY":
				continue
			case "LOST":
				if len(f) < 7 || len(f[4]) != 3 || f[4][2] != 't' || opened[f[4]] == "" || lost[f[4]] {
					return fmt.Errorf("unexpected closure: %s", line)
				}
				lost[f[4]] = true
			case "REDIALED":
				if len(f) != 9 || !lost[f[4]] || resumed[f[4]] != 0 || !strings.HasSuffix(opened[f[4]], " "+f[6]) {
					return fmt.Errorf("unexpected reconnect: %s", line)
				}
				a, err := netip.ParseAddrPort(f[5])
				if err != nil || opened[f[4]] == f[5]+" "+f[6] {
					return fmt.Errorf("invalid replacement endpoint")
				}
				replaced[f[4]] = a
				resumed[f[4]], _ = strconv.Atoi(f[7])
			case "OPEN":
				if len(f) != 7 || opened[f[4]] != "" {
					return fmt.Errorf("bad open record")
				}
				opened[f[4]] = f[5] + " " + f[6]
			case "RESUMED":
				if len(f) != 8 || opened[f[4]] != f[5]+" "+f[6] || resumed[f[4]] != 0 {
					return fmt.Errorf("socket changed %s", line)
				}
				resumed[f[4]], _ = strconv.Atoi(f[7])
			case "MISSED":
				if len(f) != 6 {
					return fmt.Errorf("bad loss record")
				}
				missed[f[4]], _ = strconv.Atoi(f[5])
			default:
				return fmt.Errorf("watcher error %s", line)
			}
		case "GATEWAY", "PASS", "END", "driver", "managed=0":
			events = append(events, strings.Join(f[1:], " "))
		}
	}
	var expected []string
	for _, stage := range []string{"before", "early", "late", "after"} {
		result := "silent"
		if stage == "before" || stage == "after" {
			result = "pong"
		}
		for _, ip := range []string{"10.77.0.2", "fd77::2"} {
			expected = append(expected, "GATEWAY "+stage+" "+ip+" "+result)
		}
	}
	expected = append(expected, "PASS OUTAGE", "managed=0 prefixes=", "driver stop=0", "END HYBRID")
	if !slices.Equal(events, expected) || downSamples < 15 || lastDown < 21000 || upSamples < 2 || len(opened) != 8 || len(resumed) != 8 || successfulExits != 2 {
		return fmt.Errorf("incomplete observations: %v down=%d last=%d up=%d sockets=%d", events, downSamples, lastDown, upSamples, len(resumed))
	}
	tun, e := captures(lines)
	if e != nil {
		return e
	}
	var fresh []observation
	streams := map[string][]observation{}
	redials := map[string]observation{}
	for _, o := range obs {
		if o.token == "" {
			fresh = append(fresh, o)
			continue
		}
		tag := o.token[2:5]
		if o.token[5] == 'n' {
			if !lost[tag] || redials[tag].frame != 0 {
				return fmt.Errorf("unexpected new TCP stream %s", tag)
			}
			redials[tag] = o
			continue
		}
		streams[tag] = append(streams[tag], o)
	}
	if len(streams) != 8 || len(redials) != len(lost) || len(replaced) != len(lost) {
		return fmt.Errorf("incomplete streams: %d redials=%d lost=%d", len(streams), len(redials), len(lost))
	}
	var replacementCaptures []capture
	for _, tag := range []string{"d4t", "d4u", "d6t", "d6u", "s4t", "s4u", "s6t", "s6u"} {
		parts := strings.Fields(opened[tag])
		packets := streams[tag]
		if len(parts) != 2 || resumed[tag] < 24000 || len(packets) < 2 || (!lost[tag] && len(packets) < 3) || (tag[2] == 'u' && missed[tag] < 3) {
			return fmt.Errorf("incomplete %s", tag)
		}
		local, e := netip.ParseAddrPort(parts[0])
		if e != nil {
			return e
		}
		dst := "203.0.113.21:39091"
		wire := "10.77.0.10"
		source := "172.31.254.1"
		if tag[1] == '6' {
			dst = "[2001:db8:77::21]:39091"
			wire = "fd77::10"
			source = "fd73:616b:6f70::1"
		}
		proto := "tcp"
		if tag[2] == 'u' {
			proto = "udp"
		}
		if parts[1] != dst {
			return fmt.Errorf("unexpected destination %s", tag)
		}
		remote := netip.MustParseAddrPort(dst)
		target := remote.Addr().String()
		if tag[0] == 's' {
			c := capture{src: local, dst: dst, proto: proto}
			if len(tun) == 0 || tun[0] != c || local.Addr().String() != source {
				return fmt.Errorf("missing selected stream %s", tag)
			}
			tun = tun[1:]
			wire = "10.77.0.10"
			remote = netip.MustParseAddrPort("203.0.113.2:1080")
		} else if local != packets[0].local {
			return fmt.Errorf("direct port changed %s", tag)
		}
		if lost[tag] {
			o := redials[tag]
			if o.protocol != "tcp" || o.remote != remote || o.local == packets[0].local || o.target != target || o.link != 0x77 || o.local.Addr().String() != wire {
				return fmt.Errorf("bad replacement path %s", tag)
			}
			if tag[0] == 's' {
				if replaced[tag].Addr().String() != source {
					return fmt.Errorf("replacement bypass %s", tag)
				}
				replacementCaptures = append(replacementCaptures, capture{src: replaced[tag], dst: dst, proto: proto})
			} else if replaced[tag] != o.local {
				return fmt.Errorf("unexpected replacement source %s", tag)
			}
		}
		for i, o := range packets {
			phase := byte('x')
			if i == 0 {
				phase = 'b'
			} else if i == len(packets)-1 && !lost[tag] {
				phase = 'r'
			}
			if o.token[5] != phase || o.protocol != proto || o.remote != remote || o.local != packets[0].local || o.target != target || o.link != 0x77 || o.local.Addr().String() != wire {
				return fmt.Errorf("wrong path or stream %s at frame %d", tag, o.frame)
			}
		}
	}
	if !slices.Equal(tun[:min(len(tun), len(replacementCaptures))], replacementCaptures) {
		return fmt.Errorf("missing TCP replacement capture")
	}
	tun = tun[len(replacementCaptures):]
	fmt.Printf("outage=26s samples=%d preserved=%d redialed=%d\n", downSamples, 8-len(lost), len(lost))
	var cases []hybridCase
	add := func(phase, app string, targets []string, via bool) {
		for _, dst := range targets {
			target := ""
			if via {
				target = dst
			}
			for _, mode := range []string{"tcp", "udp", "sendto"} {
				cases = append(cases, hybridCase{phase, app, mode, dst, target})
			}
		}
	}
	other := []string{"203.0.113.21", "2001:db8:77::21"}
	add("lan", "direct", []string{"10.77.0.21", "fd77::21"}, false)
	add("after", "direct", other, false)
	add("after", "direct", []string{"203.0.113.20", "2001:db8:77::20"}, true)
	add("after", "selected", other, true)
	return checkPaths(cases, flows, tun, fresh, outagePeer)
}
