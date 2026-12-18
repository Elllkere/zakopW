package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

func verifyOnline(dir string) error {
	log, e := os.ReadFile(filepath.Join(dir, "serial.log"))
	if e != nil {
		return e
	}
	path := filepath.Join(dir, "ethernet.pcap")
	obs, e := decode(path, true)
	if e != nil {
		return e
	}
	b, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	if e = onlineFault(b); e != nil {
		return e
	}
	_, cfgErr := os.Stat(filepath.Join(dir, "guest", "internet-vm.json"))
	return compareOnline(string(log), obs, cfgErr == nil)
}

func onlineFault(b []byte) error {
	if len(b) < 24 {
		return fmt.Errorf("missing pcap")
	}
	b = b[24:]
	le := binary.LittleEndian
	var start, end uint64
	var pongs, web, attempts [2]int
	for len(b) > 0 {
		if len(b) < 16 {
			return fmt.Errorf("short header")
		}
		size := int(le.Uint32(b[8:]))
		if size < 14 || size > len(b)-16 {
			return fmt.Errorf("short frame")
		}
		us := uint64(le.Uint32(b))*1000000 + uint64(le.Uint32(b[4:]))
		f := b[16 : 16+size]
		b = b[16+size:]
		o, data, syn := transport(f)
		if o.protocol == "" {
			continue
		}
		if o.local.String() == "10.77.0.53:39092" {
			if strings.HasPrefix(string(data), "down ") && start == 0 {
				start = us
			}
			if strings.HasPrefix(string(data), "up ") && end == 0 {
				end = us
			}
			continue
		}
		if start == 0 || us <= start+100000 || us >= start+25900000 {
			continue
		}
		j := 0
		if o.local.Addr().Is6() {
			j = 1
		}
		if (o.local.Addr().String() == "10.77.0.2" || o.local.Addr().String() == "fd77::2") && string(data) == "pong" {
			pongs[j]++
		}
		if o.protocol != "tcp" {
			continue
		}
		if syn && o.remote.Port() == 443 && f[9] == 0x77 {
			attempts[j]++
		}
		if o.local.Port() == 443 || o.local.Port() == 1080 {
			if f[3] != 0x78 {
				return fmt.Errorf("WAN response on failed A")
			}
			if len(data) > 0 {
				web[j]++
			}
		}
	}
	if start == 0 || end < start+25900000 || slices.Min(pongs[:]) < 2 || slices.Min(web[:]) == 0 || slices.Min(attempts[:]) < 3 {
		return fmt.Errorf("missing outage evidence %d/%d pong=%v data=%v syn=%v", start, end, pongs, web, attempts)
	}
	fmt.Printf("outage A gateway replies=%v A WAN SYNs=%v A WAN replies=0 B TCP data frames=%v\n", pongs, attempts, web)
	return nil
}
func compareOnline(log string, obs []observation, requireStandalone bool) error {
	lines := strings.Split(log, "\n")
	tun, e := captures(lines)
	if e != nil {
		return e
	}
	var app []observation
	probes := map[string]observation{}
	for _, o := range obs {
		src := o.local.Addr().String()
		if o.protocol != "tcp" || !(o.link == 0x77 && (src == "10.77.0.10" || src == "fd77::10") || o.link == 0x78 && (src == "10.78.0.10" || src == "fd78::10")) {
			return fmt.Errorf("unexpected link or source frame %d", o.frame)
		}
		switch o.remote.Addr().String() {
		case "203.0.113.83", "2001:db8:77::83", "203.0.113.2":
			app = append(app, o)
		case "203.0.113.81", "2001:db8:77::81", "203.0.113.82", "2001:db8:77::82":
			probes[o.local.String()] = o
		default:
			return fmt.Errorf("unexpected HTTPS destination frame %d", o.frame)
		}
	}
	if len(tun) != 8 || len(app) != 16 {
		return fmt.Errorf("TUN %d, application flows %d", len(tun), len(app))
	}
	var web [][]string
	var changes []string
	var pid string
	var switched, returned, ok, bad int
	standalone := map[string]string{"10.77.0.10": "10.77.0.2", "fd77::10": "fd77::2", "10.78.0.10": "10.78.0.2", "fd78::10": "fd78::2"}
	providers := map[string]bool{}
	var phases = [4]string{"primary", "switch", "stable", "return"}
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch f[1] {
		case "CHECK":
			var check struct {
				Source, Gateway string
				Result          struct {
					Local, Host string
					Status      int
				}
				Error string
			}
			if e := json.Unmarshal([]byte(strings.Join(f[2:], " ")), &check); e != nil {
				return e
			}
			o, found := probes[check.Result.Local]
			if !found || o.local.Addr().String() != check.Source || standalone[check.Source] != check.Gateway || check.Error != "" || check.Result.Status != 204 || check.Result.Host != "www.google.com" || !strings.HasSuffix(o.remote.Addr().String(), "81") {
				return fmt.Errorf("bad diagnostic %s", line)
			}
			delete(standalone, check.Source)
			delete(probes, check.Result.Local)
		case "FAILED":
			return fmt.Errorf("guest error %s", line)
		case "WEB":
			web = append(web, f)
		case "AUTO":
			changes = append(changes, strings.Join(f[2:], " "))
		case "HEALTH":
			if len(f) < 6 {
				return fmt.Errorf("bad probe %s", line)
			}
			if f[4] == "fail" {
				if f[3] != "10.77.0.10" && f[3] != "fd77::10" {
					return fmt.Errorf("backup failed")
				}
				bad++
				continue
			}
			if len(f) != 8 || f[4] != "ok" {
				return fmt.Errorf("bad probe %s", line)
			}
			o, seen := probes[f[5]]
			target := o.remote.Addr().String()
			if !seen || o.local.Addr().String() != f[3] || !(strings.HasSuffix(target, "81") && f[6] == "www.google.com" && f[7] == "204" || strings.HasSuffix(target, "82") && f[6] == "example.com" && f[7] == "200") {
				return fmt.Errorf("HTTPS path mismatch %s", line)
			}
			delete(probes, f[5])
			providers[f[3]+"/"+f[6]] = true
			ok++
		case "SAMPLE":
			if len(f) < 8 || f[len(f)-3] != "A=20/20" {
				return fmt.Errorf("primary changed %s", line)
			}
			if pid == "" {
				pid = f[len(f)-1]
			}
			if f[len(f)-1] != pid {
				return fmt.Errorf("process changed")
			}
			if f[3] == "ready" {
				continue
			}
			if len(f) != 11 {
				return fmt.Errorf("bad sample %s", line)
			}
			ms, err := strconv.Atoi(f[4])
			if err != nil {
				return err
			}
			if f[3] == "down" && f[7] == "BB" && f[9] == "B=5/5" && switched == 0 {
				switched = ms
			}
			if f[3] == "up" && f[7] == "AA" && f[9] == "B=300/300" && returned == 0 {
				returned = ms - 26000
			}
		}
	}
	if (requireStandalone || len(standalone) != 4) && len(standalone) != 0 || len(providers) != 8 {
		return fmt.Errorf("missing standalone paths %v or providers %v", standalone, providers)
	}
	fmt.Printf("standalone paths=%d source/provider pairs=%d\n", 4-len(standalone), len(providers))
	if len(web) != 16 || len(changes) != 4 || switched <= 0 || returned <= 0 || bad < 6 || ok < 20 {
		return fmt.Errorf("incomplete test flows=%d auto=%v switch=%d return=%d ok=%d fail=%d", len(web), changes, switched, returned, ok, bad)
	}
	for _, prefix := range []string{"0.0.0.0/0", "::/0"} {
		if !slices.Contains(changes, prefix+" metric=5 primary=false backup=true misses=3 hits=0") || !slices.Contains(changes, prefix+" metric=300 primary=true backup=true misses=0 hits=3") {
			return fmt.Errorf("bad decision %v", changes)
		}
	}
	for _, mark := range []string{"managed=0 prefixes=", "PASS ONLINE", "driver stop=0", "END HYBRID"} {
		if !strings.Contains(log, mark) {
			return fmt.Errorf("missing %s", mark)
		}
	}
	for i, f := range web {
		phase := phases[i/4]
		link := byte(0x77)
		if phase == "switch" || phase == "stable" {
			link = 0x78
		}
		dst := []string{"203.0.113.83", "2001:db8:77::83"}[i%2]
		o := app[i]
		if len(f) != 8 || f[2] != phase || f[5] != dst || f[6] != "example.com" || f[7] != "200" || o.link != link {
			return fmt.Errorf("unexpected flow %v frame %d", f, o.frame)
		}
		src, err := netip.ParseAddrPort(f[4])
		if err != nil {
			return err
		}
		if i%4 < 2 {
			if f[3] != "direct" || o.local != src || o.remote.Addr().String() != dst || o.remote.Port() != 443 {
				return fmt.Errorf("direct mismatch %v", f)
			}
		} else {
			cap := tun[(i/4)*2+i%2]
			if f[3] != "selected" || o.target != dst || o.remote.String() != "203.0.113.2:1080" || cap.src != src || cap.proto != "tcp" || cap.dst != netip.AddrPortFrom(netip.MustParseAddr(dst), 443).String() {
				return fmt.Errorf("TUN mismatch %v %+v", f, cap)
			}
		}
		fmt.Printf("%s %s %s -> %s HTTP 200 NIC=%x frame=%d\n", phase, f[3], src, dst, link, o.frame)
	}
	fmt.Printf("verified HTTPS checks=%d failed checks=%d applications=16 switch_ms=%d return_ms=%d %s\n", ok, bad, switched, returned, pid)
	return nil
}
