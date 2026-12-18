package main

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

type perfResult struct {
	Busy, Total, Hz int64
	Label           string
	Family          int
	Web             []struct {
		ID, Local                        string
		DNS, TCP, TLS, TTFB, Body, Bytes float64
	}
	UDP string
	RTT []int64
}
type usage struct {
	Label                   string
	CpuMs, WallMs, Ws0, Ws1 float64
	Tasks                   []int
}
type distribution []float64

func (d distribution) q(p float64) float64 {
	if len(d) == 0 {
		return math.NaN()
	}
	s := slices.Clone(d)
	slices.Sort(s)
	k := float64(len(d)-1) * p
	i := int(k)
	return s[i] + (k-float64(i))*(s[min(i+1, len(s)-1)]-s[i])
}

type stats struct {
	busy, total                     int64
	dns, tcp, tls, first, rate, rtt distribution
	variation                       float64
	pairs, lost, probes             int
}

func (s *stats) add(r perfResult) {
	s.busy += r.Busy
	s.total += r.Total
	for _, v := range r.Web {
		if v.Bytes == 1024 {
			s.dns = append(s.dns, v.DNS/1000)
			s.tcp = append(s.tcp, v.TCP/1000)
			s.tls = append(s.tls, v.TLS/1000)
			s.first = append(s.first, v.TTFB/1000)
		} else {
			s.rate = append(s.rate, v.Bytes*8/v.Body)
		}
	}
	for i, v := range r.RTT {
		s.probes++
		if v < 0 {
			s.lost++
			continue
		}
		s.rtt = append(s.rtt, float64(v)/1000)
		if i > 0 && r.RTT[i-1] >= 0 {
			s.variation += math.Abs(float64(v-r.RTT[i-1])) / 1000
			s.pairs++
		}
	}
}
func readPerformance(dir string, save string, groups map[string]*stats, costs map[string]usage) error {
	pcap := "outbound.pcap"
	if save != "" {
		pcap = "ethernet.pcap"
	}
	wire, e := loadPerfWire(filepath.Join(dir, pcap), save)
	if e != nil {
		return e
	}
	raw, e := os.ReadFile(filepath.Join(dir, "traffic.log"))
	if e != nil {
		return e
	}
	peer := map[string]string{}
	witness := map[string]int{}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) >= 6 && f[2] == "SOCKS" && f[len(f)-2] == "->" {
			witness[f[3]+" "+f[len(f)-1]]++
		}
		if len(f) == 7 && f[2] == "HTTPS" {
			if peer[f[3]] != "" {
				return fmt.Errorf("duplicate HTTPS %s", line)
			}
			peer[f[3]] = strings.Join(f[4:], " ")
		}
	}
	raw, e = os.ReadFile(filepath.Join(dir, "serial.log"))
	if e != nil {
		return e
	}
	logs := string(raw)
	seen := map[string]bool{}
	for _, line := range strings.Split(logs, "\n") {
		if _, value, ok := strings.Cut(line, " USAGE "); ok {
			var u usage
			if e = json.Unmarshal([]byte(value), &u); e != nil {
				return e
			}
			if u.WallMs <= 0 || costs[u.Label].Label != "" {
				return fmt.Errorf("bad usage")
			}
			costs[u.Label] = u
		}
		_, value, ok := strings.Cut(line, " SAMPLE ")
		if !ok {
			continue
		}
		var r perfResult
		if e = json.Unmarshal([]byte(value), &r); e != nil {
			return e
		}
		if strings.HasPrefix(r.Label, "w") {
			continue
		}
		if r.Hz <= 0 || r.Busy < 0 || r.Total <= 0 || r.Busy > r.Total {
			return fmt.Errorf("invalid performance counters %s", r.Label)
		}
		family := fmt.Sprint(r.Family)
		key := r.Label + "-" + family
		if len(r.Label) != 3 || seen[key] || !strings.Contains("dtgsp", r.Label[:1]) || !strings.Contains("12", r.Label[1:2]) || !strings.Contains("012", r.Label[2:]) || (family != "4" && family != "6") || len(r.Web) != 13 || len(r.RTT) != 100 {
			return fmt.Errorf("bad block %s", key)
		}
		seen[key] = true
		mode := r.Label[:1]
		via := mode == "p" || mode == "g"
		tun := via || mode == "t"
		ip := "203.0.113.23"
		if family == "6" {
			ip = "2001:db8:77::23"
		}
		path := "plain"
		if via {
			path = "socks"
		}
		expectedDNS := "plain"
		if mode == "t" || mode == "g" {
			expectedDNS = "socks"
		}
		for i, v := range r.Web {
			id := fmt.Sprintf("%s-%02d", key, i)
			if i == 12 {
				id = key + "-bulk"
				if v.Bytes != 4<<20 || v.Body <= 0 {
					return fmt.Errorf("bulk %s", id)
				}
			} else if v.Bytes != 1024 || v.DNS <= 0 || wire.dns[id] != expectedDNS {
				return fmt.Errorf("DNS mismatch %s %s", id, wire.dns[id])
			}
			if v.ID != id || !checkSource(v.Local, family == "6", tun) || v.TTFB < v.TCP || v.TLS <= 0 || v.TCP <= 0 {
				return fmt.Errorf("bad HTTPS %s %s", id, v.Local)
			}
			record := strings.Fields(peer[id])
			if len(record) != 3 || record[0] != path || record[2] != ip || wire.tcp[record[1]+" "+ip] != path || (!tun && record[1] != v.Local) {
				return fmt.Errorf("HTTP path mismatch %s local=%s peer=%v", id, v.Local, record)
			}
		}

		if !checkSource(r.UDP, family == "6", tun) {
			return fmt.Errorf("bad UDP source %s", r.UDP)
		}
		for i, us := range r.RTT {
			if us == 0 || us < -1 {
				return fmt.Errorf("invalid RTT %s", key)
			}
			token := fmt.Sprintf("%s-%03d", key, i)
			u := strings.Fields(wire.udp[token])
			if us < 0 && len(u) == 0 {
				continue
			}
			if len(u) != 3 || u[0] != fmt.Sprint(via) || u[2] != ip || (!tun && u[1] != r.UDP) {
				return fmt.Errorf("UDP mismatch %s %s %v", token, r.UDP, u)
			}
		}
		for _, k := range []string{mode, mode + family, r.Label[:2]} {
			if groups[k] == nil {
				groups[k] = &stats{}
			}
			groups[k].add(r)
		}
	}
	if !strings.Contains(logs, "PASS PERF") || strings.Contains(logs, "FAILED") || !strings.Contains(logs, "END HYBRID") {
		return fmt.Errorf("incomplete performance run (%d blocks verified)", len(seen))
	}
	if len(seen) != 60 || len(costs) != 10 {
		return fmt.Errorf("incomplete sample set %d %d", len(seen), len(costs))
	}
	for dst, count := range map[string]int{"203.0.113.20:39091": 2, "2001:db8:77::20:39091": 2, "voice.example.test:39091": 4} {
		if witness["CONNECT "+dst] != count || witness["UDP "+dst] != 2*count {
			return fmt.Errorf("unconfirmed rule %s", dst)
		}
	}
	for _, pass := range []string{"1", "2"} {
		// 82 HTTPS incl. warmup plus 8 UDP sockets on each captured block.
		for mode, count := range map[string]int{"s": 0, "p": 90, "g": 90, "t": 90} {
			match := fmt.Sprintf(" INBOUNDS %s%s %d\n", mode, pass, count)
			if !strings.Contains(strings.ReplaceAll(logs, "\r", ""), match) {
				return fmt.Errorf("unexpected TUN count: %s", match)
			}
		}
		if !strings.Contains(logs, " WITNESS s"+pass+" 192.0.2.") || strings.Count(logs, " FLOW s"+pass+" direct ") != 12 {
			return fmt.Errorf("missing rule witnesses %s", pass)
		}
	}
	return nil
}

// Pool the individual observations, not the medians of different VM boots.
func perfReport(dir string, save string, repeats ...string) error {
	groups := map[string]*stats{}
	runs := []map[string]usage{}
	for _, src := range append([]string{dir}, repeats...) {
		costs := map[string]usage{}
		if err := readPerformance(src, save, groups, costs); err != nil {
			return fmt.Errorf("%s: %w", src, err)
		}
		runs = append(runs, costs)
		save = ""
	}
	fmt.Println("case,web,bulk,mbps,dns_ms,tcp_ms,tls_ms,ttfb_ms,p95ttfb_ms,udp_ms,p95udp_ms,jitter_ms,lost,sent,guest_cpu_pct,client_cpu_pct,ws_mib")
	for _, m := range []string{"d", "t", "g", "s", "p"} {
		for _, tail := range []string{"", "4", "6", "1", "2"} {
			k := m + tail
			s := groups[k]
			if s == nil || s.pairs == 0 {
				return fmt.Errorf("no data %s", k)
			}
			ms, wall, ws, n := 0., 0., 0., 0.
			for _, block := range []string{"1", "2"} {
				if (tail == "1" || tail == "2") && tail != block {
					continue
				}
				for _, costs := range runs {
					u := costs[m+block]
					tasks := map[string]int{"d": 0, "t": 1, "g": 1, "p": 4, "s": 4}[m]
					if u.WallMs <= 0 || len(u.Tasks) != tasks {
						return fmt.Errorf("usage incomplete %s", k)
					}
					ms += u.CpuMs
					wall += u.WallMs
					ws += (u.Ws0 + u.Ws1) / 2
					n++
				}
			}
			fmt.Printf("%s,%d,%d,%.2f,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,%d,%d,", k, len(s.first), len(s.rate), s.rate.q(.5), s.dns.q(.5), s.tcp.q(.5), s.tls.q(.5), s.first.q(.5), s.first.q(.95), s.rtt.q(.5), s.rtt.q(.95), s.variation/float64(s.pairs), s.lost, s.probes)
			fmt.Printf("%.3f,", 100*float64(s.busy)/float64(s.total))
			if tail == "4" || tail == "6" {
				fmt.Println(",")
			} else {
				fmt.Printf("%.3f,%.2f\n", ms*100/(wall*4), ws/n/(1<<20))
			}
		}
	}
	return nil
}
