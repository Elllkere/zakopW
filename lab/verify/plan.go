package main

import (
	"fmt"
	"net/netip"
)

// Check coverage separately from wire equality. A duplicated successful flow
// cannot substitute for a missing family, protocol or control.
func coverage(flows []flow) error {
	type key struct{ phase, mode, host string }
	want := map[key]bool{}
	selected := []string{"10.77.0.20", "fd77::20"}
	control := []string{"10.77.0.21", "fd77::21"}
	all := append(selected, control...)
	add := func(phase string, hosts []string) {
		for _, host := range hosts {
			for _, mode := range []string{"tcp", "udp", "sendto"} {
				want[key{phase, mode, host}] = true
			}
		}
	}
	for _, phase := range []string{"before", "active", "restored", "after"} {
		add(phase, all)
		for _, host := range control {
			for _, mode := range []string{"existing-tcp", "existing-udp"} {
				want[key{phase, mode, host}] = true
			}
		}
	}
	add("cidr", all)
	add("removed", selected[:1])
	add("plain.example.test", selected)
	add("control.example.test", control)
	add("voice.example.test", []string{"fake4", "fake6"})
	for _, f := range flows {
		a, err := netip.ParseAddrPort(f.remote)
		if err != nil || a.Port() != 39091 {
			return fmt.Errorf("invalid destination %q", f.remote)
		}
		host := a.Addr().String()
		if f.phase == "voice.example.test" {
			if a.Addr().Is4() {
				host = "fake4"
			} else {
				host = "fake6"
			}
		}
		k := key{f.phase, f.mode, host}
		if !want[k] {
			return fmt.Errorf("unexpected or repeated probe: %v", k)
		}
		delete(want, k)
	}
	if len(want) != 0 {
		return fmt.Errorf("missing %d probes", len(want))
	}
	return nil
}
