package main

import (
	"fmt"
	"net/netip"
	"strings"
)

// Each probe completes before the next one starts. Check Xray's point
// of entry independently of the VM's external Ethernet trace.
type capture struct {
	src        netip.AddrPort
	dst, proto string
}

func captures(lines []string) ([]capture, error) {
	var result []capture
	var pending capture
	for _, line := range lines {
		if !strings.Contains(line, " core.log ") {
			continue
		}
		if _, rest, ok := strings.Cut(line, "processing from "); ok {
			f := strings.Fields(rest)
			if len(f) != 3 || f[1] != "to" {
				return nil, fmt.Errorf("malformed Xray TUN event")
			}
			network, source, _ := strings.Cut(f[0], ":")
			proto, destination, _ := strings.Cut(f[2], ":")
			src, e := netip.ParseAddrPort(source)
			dst, err := netip.ParseAddrPort(destination)
			if e != nil || err != nil || network != proto || (network != "tcp" && network != "udp") {
				return nil, fmt.Errorf("invalid Xray TUN endpoints")
			}
			result = append(result, capture{src: src, dst: dst.String(), proto: proto})
			continue
		}
		// Archived packet traces have two records per capture.
		if !strings.Contains(line, "[capture]: inbound ") {
			continue
		}
		f := strings.Fields(line)
		proto := "tcp"
		if strings.Contains(line, "packet connection") {
			proto = "udp"
		}
		switch f[len(f)-2] {
		case "from":
			src, err := netip.ParseAddrPort(f[len(f)-1])
			if err != nil || pending.src.IsValid() {
				return nil, fmt.Errorf("ambiguous TUN source %s", line)
			}
			pending = capture{src: src, proto: proto}
		case "to":
			if proto != pending.proto {
				return nil, fmt.Errorf("missing TUN source %s", line)
			}
			pending.dst = f[len(f)-1]
			result = append(result, pending)
			pending = capture{}
		default:
			return nil, fmt.Errorf("unknown TUN event %s", line)
		}
	}
	if pending.src.IsValid() {
		return nil, fmt.Errorf("unfinished TUN log")
	}
	return result, nil
}

func checkRoutes(lines []string, pool string) error {
	fake := pool + " 2001:2::/48"
	single := "10.77.0.20/32 fd77::20/128 " + fake
	expected := map[string]string{
		"before": "", "tun-only": "", "active": single, "removed": "fd77::20/128 " + fake,
		"cidr": "10.77.0.20/31 fd77::20/127 " + fake, "restored": single, "controller-off": "", "after": "",
	}
	var phase, tun string
	defaults := map[string]string{}
	missing := map[string]bool{}
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		switch f[1] {
		case "TUN":
			tun = f[2]
		case "SNAPSHOT":
			if len(missing) > 0 {
				return fmt.Errorf("missing routes in %s: %v", phase, missing)
			}
			phase = f[2]
			plan, ok := expected[phase]
			if !ok {
				return fmt.Errorf("unexpected snapshot %s", phase)
			}
			delete(expected, phase)
			for _, p := range strings.Fields("0.0.0.0/0 ::/0 " + plan) {
				missing[p] = true
			}
		case "ROUTE":
			if len(f) < 8 {
				return fmt.Errorf("incomplete route %s", line)
			}
			p := f[2]
			if p == "0.0.0.0/0" || p == "::/0" {
				route := strings.Join(f[3:7], " ")
				if phase == "before" {
					defaults[p] = route
				}
				if !missing[p] || f[3] == tun || defaults[p] != route {
					return fmt.Errorf("default changed: %s", line)
				}
			} else if f[3] == tun && f[6] == "proto=2" {
				if phase == "after" {
					return fmt.Errorf("residual TUN route %s", line)
				}
				continue
			} else if f[3] == tun || f[5] == "metric=37" || missing[p] {
				if !missing[p] || f[3] != tun || f[5] != "metric=37" {
					return fmt.Errorf("unexpected route %s", line)
				}
			} else {
				continue
			}
			delete(missing, p)
		}
	}
	if len(expected) > 0 || len(missing) > 0 || tun == "" {
		return fmt.Errorf("incomplete route snapshots")
	}
	return nil
}
