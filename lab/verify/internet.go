package main

import (
	"encoding/csv"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Online traffic is encrypted. Match the first SYN or UDP packet of each
// guest flow to its endpoint. For SOCKS decode CONNECT or the UDP envelope.
func verifyLive(dir string) error {
	data, e := os.ReadFile(filepath.Join(dir, "serial.log"))
	if e != nil {
		return e
	}
	peer, e := os.ReadFile(filepath.Join(dir, "traffic.log"))
	if e != nil {
		return e
	}
	sites := map[string]string{}
	for _, line := range strings.Split(string(peer), "\n") {
		f := strings.Fields(line)
		if len(f) == 5 && f[2] == "SITE" {
			sites[f[3]] = f[4]
		}
	}
	lines := strings.Split(string(data), "\n")
	compare := strings.Contains(string(data), " COMPARE start")
	want := expectedLive(compare)
	if e := liveRoutes(lines, compare); e != nil {
		return e
	}
	obs, e := decode(filepath.Join(dir, "ethernet.pcap"), true)
	if e != nil {
		return e
	}
	tun, e := captures(lines)
	if e != nil {
		return e
	}
	fmt.Printf("outgoing=%d TUN=%d\n", len(obs), len(tun))
	file, e := os.Create(filepath.Join(dir, "internet.csv"))
	if e != nil {
		return e
	}
	defer file.Close()
	w := csv.NewWriter(file)
	w.Write([]string{"phase", "mode", "host", "ip", "local", "response", "result", "expected", "frame", "source", "destination", "socks_target", "tun", "path_match"})
	matches, success, count, overlap := 0, 0, 0, 0
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) < 9 || f[1] != "LIVE" {
			continue
		}
		phase, mode, host, ip := f[2], f[3], f[4], f[5]
		key := phase + " " + mode + " " + host
		if !want[key] {
			return fmt.Errorf("unexpected probe %s", key)
		}
		delete(want, key)
		local, err := netip.ParseAddrPort(f[6])
		proto := "tcp"
		if mode == "h3" {
			proto = "udp"
		}
		selected := (phase == "active" || phase == "control") && (host == "discord.com" || host == "gateway.discord.gg") || phase == "active" && (host == "www.google.com" || host == "cloudflare-quic.com")
		path := "direct"
		if selected {
			path = "socks"
		}
		capMatch := false
		for j, c := range tun {
			if c.proto == proto && c.src.Port() == local.Port() && c.dst == ip+":443" {
				capMatch = true
				tun = append(tun[:j], tun[j+1:]...)
				break
			}
		}
		var found observation
		for j, o := range obs {
			if o.protocol != proto {
				continue
			}
			if o.target == host || (o.target == "" && o.remote.Addr().String() == ip && o.local.Port() == local.Port()) {
				found = o
				obs = append(obs[:j], obs[j+1:]...)
				break
			}
		}
		ok := err == nil && found.frame != 0 && selected == capMatch
		if selected {
			ok = ok && found.target == host && strings.HasPrefix(ip, "192.0.2.")
		} else {
			ok = ok && found.target == "" && sites[host] == ip && found.local.Port() == local.Port() && (local.Addr().IsUnspecified() || local == found.local)
		}
		if found.frame != 0 {
			label := "direct"
			if found.target != "" {
				label = host
			}
			ok = ok && strings.Contains(string(peer), strings.ToUpper(proto)+" "+found.local.String()+" "+label+" "+sites[host])
		}
		result := strings.Join(f[8:], " ")
		if phase != "overlap" {
			count++
			if ok {
				matches++
				if result == "result=<nil>" && validResponse(mode, host, f[7]) {
					success++
				}
			}
		} else {
			overlap++
		}
		fmt.Printf("%s %s %s %s frame=%d tun=%t path=%t %s\n", phase, mode, host, f[7], found.frame, capMatch, ok, result)
		w.Write([]string{phase, mode, host, ip, f[6], f[7], result, path, strconv.Itoa(found.frame), found.local.String(), found.remote.String(), found.target, strconv.FormatBool(capMatch), strconv.FormatBool(ok)})
	}
	w.Flush()
	if e = w.Error(); e != nil {
		return e
	}
	fmt.Printf("excluding overlap diagnostic: %d/%d paths matched, %d successful exchanges, %d unpaired wire flows, %d unpaired TUN events\n", matches, count, success, len(obs), len(tun))
	if len(want) != 0 || count != 20 || (compare && overlap != 0) || (!compare && overlap != 1) || success != count || len(obs) != 0 || len(tun) != 0 || !strings.HasSuffix(strings.TrimSpace(string(data)), "EXIT 0") {
		return fmt.Errorf("incomplete online coverage or failed probe, see internet.csv")
	}
	return nil
}
