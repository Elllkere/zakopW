package main

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

func verifyHeld(dir string, retired bool) error {
	raw, e := os.ReadFile(filepath.Join(dir, "serial.log"))
	if e != nil {
		return e
	}
	obs, e := readPCAP(filepath.Join(dir, "ethernet.pcap"))
	if e != nil {
		return e
	}
	return checkHeld(string(raw), obs, retired || strings.Contains(string(raw), " REBOUND "))
}

func heldTarget(tag string, stage int, answers map[string][]string) (string, string) {
	swap := stage >= 1 && stage <= 5
	ipSwap := stage >= 2 && stage <= 4
	via := false
	tail := "23"
	switch tag[0] {
	case 'p', 'q':
		tail = "22"
		via = (tag[0] == 'q') == swap
	case 'i':
		tail = "20"
		via = !ipSwap
	case 'j':
		tail = "21"
		via = ipSwap
	case 'k':
		via = true
	case 'd', 'e':
		label := "voice"
		if tag[0] == 'e' {
			label = "cdn"
		}
		i := 0
		if tag[1] == '6' {
			i = 1
		}
		pair := answers[strconv.Itoa(stage)+"/"+label]
		if len(pair) != 2 {
			return "missing", "missing"
		}
		target := pair[i]
		if (stage == 3) == (tag[0] == 'e') {
			target = label + ".example.test"
		}
		return pair[i], target
	}
	ip := "203.0.113." + tail
	if tag[1] == '6' {
		ip = "2001:db8:77::" + tail
	}
	if via {
		return ip, "proxy"
	}
	return ip, ip
}

func compareHeld(log string, obs []observation) error {
	return checkHeld(log, obs, false)
}

func checkHeld(log string, obs []observation, retired bool) error {
	rows := map[string][]string{}
	answers := map[string][]string{}
	var events []string
	var pids string
	finished := map[string]bool{}
	for _, line := range strings.Split(log, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch f[1] {
		case "FINISHED":
			if len(f) != 3 || len(f[2]) != 1 || !strings.Contains("pqijdeck", f[2]) || finished[f[2]] {
				return fmt.Errorf("invalid finish %s", line)
			}
			finished[f[2]] = true
		case "STAGE":
			if len(f) != 5 || len(strings.Split(f[3], "/")) != 4 || len(strings.Split(f[4], "/")) != 8 {
				return fmt.Errorf("bad PID record")
			}
			if pids == "" {
				pids = f[3] + " " + f[4]
			}
			if pids != f[3]+" "+f[4] {
				return fmt.Errorf("process changed")
			}
			events = append(events, "start"+f[2])
		case "COMPLETE":
			events = append(events, "end"+f[2])
		case "LOOKUP":
			if len(f) != 5 {
				return fmt.Errorf("bad lookup")
			}
			answers[f[2]+"/"+f[3]] = strings.Split(f[4], ",")
		case "HELD", "FRESH", "MID", "REBOUND":
			if len(f) < 6 {
				return fmt.Errorf("bad sample %s", line)
			}
			key := f[1] + f[2] + f[3]
			if rows[key] != nil {
				return fmt.Errorf("duplicate %s", key)
			}
			rows[key] = f
		case "worker-error", "FAILED":
			return fmt.Errorf("guest error %s", line)
		case "PASS", "driver", "END", "managed=0":
			events = append(events, strings.Join(f[1:], " "))
		default:
			if len(f) > 2 && f[2] == "UPDATED" {
				events = append(events, f[1])
			}
		}
	}
	var want []string
	for stage := 0; stage < 7; stage++ {
		st := strconv.Itoa(stage)
		if stage > 0 {
			want = append(want, "held"+st)
		}
		want = append(want, "start"+st, "end"+st)
		for _, label := range []string{"voice", "cdn"} {
			pair := answers[st+"/"+label]
			if len(pair) != 2 {
				return fmt.Errorf("missing lookup stage %s", st)
			}
			if (stage == 3) == (label == "cdn") {
				if !strings.HasPrefix(pair[0], "192.0.2.") || !strings.HasPrefix(pair[1], "2001:2:") {
					return fmt.Errorf("bad FakeIP %v", pair)
				}
			} else if strings.Join(pair, ",") != "10.77.0.21,fd77::21" {
				return fmt.Errorf("bad real address %v", pair)
			}
		}
	}
	want = append(want, "managed=0 prefixes=", "PASS HELD", "driver stop=0", "END HYBRID")
	if len(finished) != 8 || !slices.Equal(events, want) || strings.Join(answers["after/voice"], ",") != "10.77.0.21,fd77::21" {
		return fmt.Errorf("incomplete events: %v", events)
	}
	wire := map[string][]observation{}
	for _, o := range obs {
		if len(o.token) != 14 || o.link != 0x77 {
			return fmt.Errorf("unexpected frame %d", o.frame)
		}
		wire[o.token] = append(wire[o.token], o)
	}
	fmt.Printf("PIDs %s\n", pids)
	fmt.Println("tag stage0 stage1 stage2 stage3 stage4 stage5 stage6")
	heldOK, heldAttempts, freshOK, midOK, midSent := 0, 0, 0, 0, 0
	var windowOK, windowN [7]int
	statuses := map[string]int{}
	var direct, tunneled int
	rebound := 0
	stopped := map[string]int{"p": 1, "q": 1, "i": 2, "j": 2, "d": 3}
	retiredTCP, retiredUDP := 0, 0
	for _, role := range "pqijdeck" {
		for _, fam := range "46" {
			for _, proto := range "tus" {
				tag := string([]rune{role, fam, proto})
				cutoff := stopped[string(role)]
				var local string
				var stream netip.AddrPort
				dst, initial := heldTarget(tag, 0, answers)
				checkPath := func(token string, f []string) (string, error) {
					packets := wire[token]
					delete(wire, token)
					path, err := probePath(packets, f)
					if err != nil {
						return "", err
					}
					for _, packet := range packets {
						if proto == 't' {
							if stream.IsValid() && stream != packet.local {
								return "", fmt.Errorf("TCP stream replaced %s", tag)
							}
							stream = packet.local
						}
						expect := dst
						if role == 'd' {
							expect = "voice.example.test"
						}
						if packet.target != expect {
							return "", fmt.Errorf("unexpected destination %s -> %s", token, packet.target)
						}
					}
					if role == 'c' || role == 'k' {
						if path == "-" || (path == "T") != (role == 'k') {
							return "", fmt.Errorf("control path changed %s", token)
						}
						if role == 'c' {
							direct++
						} else {
							tunneled++
						}
					}
					return path, nil
				}
				fmt.Print(tag)
				for stage := 0; stage < 7; stage++ {
					st := strconv.Itoa(stage)
					f := rows["HELD"+st+tag]
					if len(f) != 7 {
						return fmt.Errorf("missing held sample %s %s", st, tag)
					}
					if stage > 0 {
						m := rows["MID"+st+tag]
						if len(m) != 6 {
							return fmt.Errorf("missing transition")
						}
						sent, e := strconv.Atoi(m[4])
						ok, e2 := strconv.Atoi(m[5])
						if e != nil || e2 != nil || sent < 1 || sent > 200 || ok < 0 || ok > sent || (ok != sent && (role == 'c' || role == 'k')) {
							return fmt.Errorf("bad transition %v", m)
						}
						midOK += ok
						midSent += sent
						windowOK[stage] += ok
						windowN[stage] += sent
						seen := 0
						for seq := 1; seq <= sent; seq++ {
							token := fmt.Sprintf("zw%s%c%08d", tag, 'h'+stage, seq)
							path, err := checkPath(token, f)
							if err != nil {
								return err
							}
							if path != "-" {
								seen++
							}
						}
						if seen < ok {
							return fmt.Errorf("missing transition frames %s %d", tag, stage)
						}
						if retired && cutoff != 0 && stage > cutoff && (seen != 0 || ok != 0) {
							return fmt.Errorf("old flow resumed %s before stage %d", tag, stage)
						}
					}
					if local == "" {
						local = f[4]
					}
					if local != f[4] || f[5] != netip.AddrPortFrom(netip.MustParseAddr(dst), 39091).String() {
						return fmt.Errorf("changed socket %v", f)
					}
					result := strings.Split(f[6], ",")
					if len(result) != 3 {
						return fmt.Errorf("bad statuses")
					}
					fmt.Print(" ")
					for i, status := range result {
						heldAttempts++
						statuses[status]++
						token := fmt.Sprintf("zw%s%c%08d", tag, 'a'+stage, i+1)
						path, e := checkPath(token, f)
						if e != nil {
							return e
						}
						if retired {
							stop := cutoff != 0 && stage >= cutoff
							if stop && stage == cutoff && i == 0 {
								if proto == 't' {
									retiredTCP++
								} else {
									retiredUDP++
								}
							}
							if stop && (status == "ok" || path != "-") {
								return fmt.Errorf("old flow still active %s %s", token, path)
							}
							if !stop && (status != "ok" || (path == "T") != (dst != initial)) {
								return fmt.Errorf("unaffected flow changed %s %s", token, path)
							}
						}
						if status != "ok" {
							if stage == 0 || role == 'c' || role == 'k' {
								return fmt.Errorf("baseline or control failed %v", f)
							}
							if path == "-" {
								path = "x"
							} else {
								path = strings.ToLower(path)
							}
						} else {
							heldOK++
							if path == "-" {
								return fmt.Errorf("missing echo frame %s", token)
							}
							if stage == 0 && (path == "T") != (dst != initial) {
								return fmt.Errorf("baseline route mismatch %s", tag)
							}
						}
						fmt.Print(path)
					}
					if stage > 0 && strings.Contains([]string{"", "pq", "ij", "de", "de", "ij", "pq"}[stage], string(role)) {
						fresh := rows["FRESH"+st+tag]
						target, expect := heldTarget(tag, stage, answers)
						if len(fresh) != 7 || fresh[6] != "ok" || fresh[5] != netip.AddrPortFrom(netip.MustParseAddr(target), 39091).String() {
							return fmt.Errorf("new socket failed %v", fresh)
						}
						token := fmt.Sprintf("zw%s%c%08d", tag, 'A'+stage, 1)
						packet := wire[token]
						delete(wire, token)
						path, e := probePath(packet, fresh)
						if e != nil {
							return e
						}
						if path == "-" || (path == "T") != (target != expect) {
							return fmt.Errorf("new route mismatch %v path=%s", fresh, path)
						}
						if expect == "proxy" {
							expect = target
						}
						for _, p := range packet {
							if p.target != expect {
								return fmt.Errorf("new target mismatch %s frame %d", tag, p.frame)
							}
						}
						freshOK++
					}
				}
				if retired && proto != 't' && strings.ContainsRune("pqijd", role) {
					r := rows["REBOUND6"+tag]
					if len(r) != 7 || r[6] != "ok" || r[5] != rows["HELD0"+tag][5] {
						return fmt.Errorf("missing successful rebind %s", tag)
					}
					addr, err := netip.ParseAddrPort(r[4])
					if err != nil || addr.Port() != netip.MustParseAddrPort(local).Port() {
						return fmt.Errorf("different port on rebind %s", tag)
					}
					token := "zw" + tag + "R00000001"
					path, err := checkPath(token, r)
					if err != nil || path == "-" || (path == "T") != (dst != initial) {
						return fmt.Errorf("bad rebind route %s %s: %v", tag, path, err)
					}
					rebound++
				}
				fmt.Println()
			}
		}
	}
	if len(wire) != 0 {
		return fmt.Errorf("unexpected tokens: %d", len(wire))
	}
	if retired {
		if !strings.Contains(log, " RELEASED") || !strings.Contains(log, "first.err retirement clean") || strings.Count(log, "first.err retired flows=") != 6 {
			return fmt.Errorf("missing retirement or cleanup")
		}
		fmt.Printf("retired=%d (%d TCP, %d UDP), port reuse=%d/20\n", retiredTCP+retiredUDP, retiredTCP, retiredUDP, rebound)
	}
	fmt.Printf("control echoes including windows direct=%d tunneled=%d\n", direct, tunneled)
	fmt.Printf("held statuses=%v\n", statuses)
	for i := 1; i <= 6; i++ {
		fmt.Printf("window %d replies=%d/%d\n", i, windowOK[i], windowN[i])
	}
	fmt.Printf("held echoes=%d/%d between stages=%d/%d fresh=%d/72\n", heldOK, heldAttempts, midOK, midSent, freshOK)
	return nil
}

func probePath(obs []observation, f []string) (string, error) {
	path := "-"
	for _, o := range obs {
		src, err := netip.ParseAddrPort(f[4])
		if err != nil {
			return "", err
		}
		if (f[3][2] == 't') != (o.protocol == "tcp") {
			return "", fmt.Errorf("protocol error")
		}
		next := "D"
		if o.remote.String() == "203.0.113.2:1080" {
			next = "T"
		} else if src.Port() != o.local.Port() || o.remote.String() != f[5] {
			return "", fmt.Errorf("direct route mismatch %v frame %d", f, o.frame)
		}
		if path != "-" && path != next {
			return "", fmt.Errorf("duplicated path frame %d", o.frame)
		}
		path = next
	}
	return path, nil
}
