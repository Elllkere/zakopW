// Compare sequential guest observations with the independent QEMU Ethernet trace.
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

type flow struct{ phase, mode, local, remote, result string }

func main() {
	if len(os.Args) == 3 && os.Args[1] == "-profiles" {
		if err := verifyProfiles(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "-lifecycle" {
		if err := verifyLifecycle(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) >= 4 && os.Args[1] == "-perf-combine" {
		if err := perfReport(os.Args[2], "", os.Args[3:]...); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if (len(os.Args) == 3 || len(os.Args) == 4) && os.Args[1] == "-perf" {
		save := ""
		if len(os.Args) == 4 {
			save = os.Args[3]
		}
		if err := perfReport(os.Args[2], save); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 3 && (os.Args[1] == "-held" || os.Args[1] == "-retired") {
		if err := verifyHeld(os.Args[2], os.Args[1] == "-retired"); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "-live-rules" {
		if err := verifyRules(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "-system-dns" {
		if err := verifySystemDNS(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "-online-failover" {
		if err := verifyOnline(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "-failover" {
		if err := verifyFailover(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "-outage" {
		if e := verifyOutage(os.Args[2]); e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "-handover" {
		if err := verifyHandover(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "-hybrid" {
		if err := verifyHybrid(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "-internet" {
		if e := verifyLive(os.Args[2]); e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: verify [-internet|-hybrid|-handover|-outage|-failover|-online-failover|-system-dns|-live-rules|-held|-retired|-lifecycle|-profiles|-perf] RUN_DIRECTORY")
		os.Exit(2)
	}
	if e := verify(os.Args[1]); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func verify(dir string) error {
	data, e := os.ReadFile(filepath.Join(dir, "serial.log"))
	if e != nil {
		return e
	}
	var flows []flow
	lines := strings.Split(string(data), "\n")
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) >= 7 && f[1] == "FLOW" {
			flows = append(flows, flow{f[2], f[3], f[4], f[5], strings.Join(f[6:], " ")})
		}
	}
	// Historical run1 used the router pool. Match the DNS result and routes against the same pool.
	pool := "192.0.2.0/24"
	if strings.Contains(string(data), " ROUTE 198.18.0.0/15 ") {
		pool = "198.18.0.0/15"
	}
	if e := checkRoutes(lines, pool); e != nil {
		return e
	}
	tun, e := captures(lines)
	if e != nil {
		return e
	}
	obs, e := readPCAP(filepath.Join(dir, "ethernet.pcap"))
	if e != nil {
		return e
	}
	fmt.Printf("guest=%d wire=%d tun=%d\n", len(flows), len(obs), len(tun))
	if len(flows) != len(obs) || len(flows) == 0 {
		return fmt.Errorf("incomplete or ambiguous trace")
	}
	file, e := os.Create(filepath.Join(dir, "comparison.csv"))
	if e != nil {
		return e
	}
	defer file.Close()
	w := csv.NewWriter(file)
	w.Write([]string{"phase", "mode", "local", "destination", "frame", "wire_source", "wire_destination", "socks_target", "tun_source", "match"})
	errs := 0
	totals := map[string][2]int{}
	existing := map[string]string{}
	for i, f := range flows {
		o := obs[i]
		ok := f.result == "result=<nil>"
		local, err := netip.ParseAddrPort(f.local)
		if err != nil {
			return err
		}
		remote, err := netip.ParseAddrPort(f.remote)
		if err != nil {
			return err
		}
		proto := strings.TrimPrefix(f.mode, "existing-")
		if proto == "sendto" {
			proto = "udp"
		}
		ok = ok && proto == o.protocol
		dst := remote.Addr().String()
		if strings.HasPrefix(f.mode, "existing-") {
			key := f.mode + f.remote
			if f.phase == "before" {
				existing[key] = f.local
			}
			ok = ok && existing[key] == f.local
		}
		selected := f.phase == "cidr" || f.phase == "voice.example.test" || f.phase == "plain.example.test" ||
			((f.phase == "active" || f.phase == "restored") && (dst == "10.77.0.20" || dst == "fd77::20"))
		sock := ""
		tunSource := ""
		t := totals[f.phase]
		if selected {
			if len(tun) == 0 {
				return fmt.Errorf("missing TUN capture for probe %d", i+1)
			}
			c := tun[0]
			tun = tun[1:]
			tunSource = c.src.String()
			ok = ok && c.dst == f.remote && c.proto == proto && c.src.Port() == local.Port() && (local.Addr().IsUnspecified() || c.src == local)
			expected := dst
			if f.phase == "voice.example.test" {
				expected = f.phase
				ok = ok && (netip.MustParsePrefix(pool).Contains(remote.Addr()) || netip.MustParsePrefix("2001:2::/48").Contains(remote.Addr()))
			}
			sock = o.target
			ok = ok && sock == expected && o.remote == netip.MustParseAddrPort("10.77.0.2:1080")
			t[1]++
		} else {
			ok = ok && o.remote == remote && o.local.Port() == local.Port() && (local.Addr().IsUnspecified() || local.Addr() == o.local.Addr())
			t[0]++
		}
		totals[f.phase] = t
		if !ok {
			errs++
			fmt.Printf("mismatch #%d: %+v %v\n", i+1, f, o)
		}
		w.Write([]string{f.phase, f.mode, f.local, f.remote, strconv.Itoa(o.frame), o.local.String(), o.remote.String(), sock, tunSource, strconv.FormatBool(ok)})
	}
	w.Flush()
	if e = w.Error(); e != nil {
		return e
	}
	fmt.Println("phase direct socks")
	for _, phase := range []string{"before", "active", "plain.example.test", "control.example.test", "voice.example.test", "removed", "cidr", "restored", "after"} {
		t := totals[phase]
		fmt.Println(phase, t[0], t[1])
	}
	if len(tun) > 0 {
		return fmt.Errorf("%d extra TUN captures", len(tun))
	}
	if e := coverage(flows); e != nil {
		return e
	}
	if errs > 0 || len(existing) != 4 || len(flows) != 97 || !strings.HasSuffix(strings.TrimSpace(string(data)), "\nEXIT 0") {
		return fmt.Errorf("mismatches=%d; need 97 probes, 4 preserved sockets and guest exit 0", errs)
	}
	return nil
}
