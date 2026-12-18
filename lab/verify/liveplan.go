package main

import (
	"fmt"
	"strings"
)

func validResponse(mode, host, status string) bool {
	switch mode {
	case "h3":
		return strings.HasPrefix(status, "HTTP/3.0/") && strings.HasSuffix(status, "/h3")
	case "ws":
		return strings.HasPrefix(status, "Hello/op10/")
	case "tcp":
		if host == "discord.com" {
			return status == "HTTP/1.1/200/gateway-ok"
		}
		return strings.HasPrefix(status, "HTTP/1.1/")
	}
	return false
}

func expectedLive(compare bool) map[string]bool {
	want := map[string]bool{}
	common := []string{"tcp discord.com", "ws gateway.discord.gg", "h3 www.google.com", "tcp www.cloudflare.com", "tcp www.microsoft.com"}
	if compare {
		for _, phase := range []string{"before", "active", "control", "after"} {
			for _, request := range common {
				want[phase+" "+request] = true
			}
		}
	} else {
		for _, phase := range []string{"before", "active"} {
			for _, request := range append(common, "tcp example.com", "h3 cloudflare-quic.com", "h3 www.cloudflare.com") {
				want[phase+" "+request] = true
			}
		}
		want["overlap tcp www.cloudflare.com"] = true
		for _, request := range []string{"tcp example.com", "tcp discord.com", "tcp www.cloudflare.com", "h3 www.google.com"} {
			want["after "+request] = true
		}
	}
	return want
}

// Require both default routes to retain their Ethernet interface, gateway
// and metric through both profiles, including the two cleanup snapshots.
func liveRoutes(lines []string, compare bool) error {
	phases := []string{"before", "198.18.0.0/15", "between", "192.0.2.0/24", "after"}
	if compare {
		phases[1] = phases[3]
	}
	i := -1
	defaults := map[string]string{}
	missing := map[string]bool{}
	tun := ""
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		switch f[1] {
		case "TUN":
			tun = f[2]
		case "SNAPSHOT":
			i++
			if len(missing) > 0 || i >= len(phases) || f[2] != phases[i] {
				return fmt.Errorf("invalid snapshot %d or missing routes %v", i, missing)
			}
			missing["0.0.0.0/0"] = true
			missing["::/0"] = true
			if i == 1 || i == 3 {
				missing[phases[i]] = true
				missing["2001:2::/48"] = true
			}
		case "ROUTE":
			if len(f) < 8 || i < 0 {
				return fmt.Errorf("bad route %s", line)
			}
			p := f[2]
			if p == "0.0.0.0/0" || p == "::/0" {
				route := strings.Join(f[3:7], " ")
				if i == 0 {
					defaults[p] = route
				}
				if !missing[p] || defaults[p] != route || f[3] == tun {
					return fmt.Errorf("changed default %s", line)
				}
				delete(missing, p)
			} else if f[5] == "metric=37" || missing[p] || f[3] == tun && f[6] != "proto=2" {
				if !missing[p] || f[3] != tun || f[5] != "metric=37" {
					return fmt.Errorf("unexpected route %s", line)
				}
				delete(missing, p)
			}
		}
	}
	if i != 4 || len(missing) > 0 {
		return fmt.Errorf("incomplete internet snapshots")
	}
	return nil
}
