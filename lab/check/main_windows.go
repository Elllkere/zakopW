// Windows guest only. Never starts the TUN on the development machine.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	ip "golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"zakopw/internal/policy"
)

var failed bool

func note(f string, a ...any) {
	fmt.Printf("%s %s\n", time.Now().Format("15:04:05.000"), fmt.Sprintf(f, a...))
}
func bad(f string, a ...any) { failed = true; note("ERROR "+f, a...) }
func main() {
	name, _ := os.Hostname()
	nic, err := net.InterfaceByName("ZakopW-Lab")
	if !strings.EqualFold(name, "ZAKOPW-LAB") || err == nil || nic != nil {
		note("refusing: wrong host or active adapter")
		os.Exit(1)
	}
	if _, err = os.Stat(`C:\Lab\guest.marker`); err != nil {
		note("missing guest marker")
		os.Exit(1)
	}
	ns, _ := net.Interfaces()
	found := false
	for _, n := range ns {
		if n.HardwareAddr.String() == "52:54:00:77:00:10" {
			found = true
		}
	}
	if !found {
		note("wrong NIC")
		os.Exit(1)
	}
	if len(os.Args) == 3 && os.Args[1] == "-perf" {
		err = perfMode(os.Args[2])
		if !failed && err == nil {
			note("PERF STOPPED")
		}
	} else if len(os.Args) >= 2 && os.Args[1] == "-internet" {
		err = internet()
	} else {
		err = run()
	}
	if err != nil {
		bad("%v", err)
	}
	if failed {
		os.Exit(1)
	}
}

type child struct {
	cmd  *exec.Cmd
	done chan error
	file *os.File
}

func start(logfile, exe string, args ...string) (*child, error) {
	f, e := os.Create(logfile)
	if e != nil {
		return nil, e
	}
	c := exec.Command(exe, args...)
	c.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP}
	c.Stdout = f
	c.Stderr = f
	if e = c.Start(); e != nil {
		f.Close()
		return nil, e
	}
	ch := &child{c, make(chan error, 1), f}
	go func() { ch.done <- c.Wait(); close(ch.done) }()
	note("START %s pid=%d", exe, c.Process.Pid)
	return ch, nil
}
func (c *child) alive() bool {
	select {
	case e := <-c.done:
		bad("unexpected exit %s %v", c.cmd.Path, e)
		return false
	default:
		return true
	}
}
func (c *child) stop() {
	pid := uint32(c.cmd.Process.Pid)
	e := windows.GenerateConsoleCtrlEvent(windows.CTRL_BREAK_EVENT, pid)
	note("STOP %s signal=%v", c.cmd.Path, e)
	select {
	case e := <-c.done:
		if e != nil {
			bad("exit %v", e)
		}
	case <-time.After(25 * time.Second):
		bad("stop timeout")
		c.cmd.Process.Kill()
		<-c.done
	}
	c.file.Close()
	b, _ := os.ReadFile(c.file.Name())
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		note("%s %s", c.file.Name(), strings.TrimSpace(line))
	}
}
func snapshot(phase string) map[string]bool {
	note("SNAPSHOT %s", phase)
	table := map[string]bool{}
	rows, e := ip.GetIPForwardTable2(windows.AF_UNSPEC)
	if e != nil {
		bad("table %v", e)
		return table
	}
	for _, r := range rows {
		p := r.DestinationPrefix.Prefix()
		n := p.String()
		if p.Bits() == 0 || strings.HasPrefix(n, "10.77.") || strings.HasPrefix(n, "fd77:") || strings.HasPrefix(n, "172.31.") || strings.HasPrefix(n, "fd73:") || n == policy.RouterFake4 || n == policy.Fake6 || n == policy.Fake4 {
			note("ROUTE %s if=%d gw=%s metric=%d proto=%d ttl=%d", n, r.InterfaceIndex, r.NextHop.Addr(), r.Metric, r.Protocol, r.ValidLifetime)
		}
		table[n] = true
	}
	return table
}
func wait(cond func() bool) bool {
	for i := 0; i < 100; i++ {
		if cond() {
			return true
		}
		time.Sleep(time.Second)
	}
	return false
}
func hasRoute(ipstr string) bool {
	rows, _ := ip.GetIPForwardTable2(windows.AF_UNSPEC)
	for _, r := range rows {
		if r.DestinationPrefix.Prefix().String() == ipstr {
			return true
		}
	}
	return false
}

const marker = "zakopw-probe/1"

func exchange(phase, mode, remote string, c net.Conn) {
	c.SetDeadline(time.Now().Add(12 * time.Second))
	var e error
	b := make([]byte, len(marker))
	if mode == "sendto" {
		dst := netip.MustParseAddrPort(remote)
		u := c.(*net.UDPConn)
		_, e = u.WriteToUDPAddrPort([]byte(marker), dst)
		if e == nil {
			var src netip.AddrPort
			_, src, e = u.ReadFromUDPAddrPort(b)
			if e == nil && src != dst {
				e = fmt.Errorf("unexpected source %v", src)
			}
		}
	} else {
		_, e = c.Write([]byte(marker))
		if e == nil {
			_, e = io.ReadFull(c, b)
		}
	}
	if e == nil && string(b) != marker {
		e = fmt.Errorf("bad echo")
	}
	note("FLOW %s %s %s %s result=%v", phase, mode, c.LocalAddr(), remote, e)
	if e != nil {
		failed = true
	}
}
func probe(phase, host string) {
	dst := net.JoinHostPort(host, "39091")
	for _, mode := range []string{"tcp", "udp", "sendto"} {
		var c net.Conn
		var e error
		if mode == "sendto" {
			n := "udp4"
			if strings.Contains(host, ":") {
				n = "udp6"
			}
			c, e = net.ListenUDP(n, nil)
		} else {
			c, e = net.DialTimeout(mode, dst, 12*time.Second)
		}
		if e != nil {
			bad("%s %s %s dial %v", phase, mode, dst, e)
			continue
		}
		exchange(phase, mode, dst, c)
		c.Close()
	}
}
func run() error {
	p, e := policy.Read("examples/vm.json")
	if e != nil {
		return e
	}
	save := func(prefixes []string) error {
		cfg := p.Config
		cfg.Prefixes = prefixes
		b, e := json.Marshal(cfg)
		if e != nil {
			return e
		}
		if e = os.WriteFile("next.json", b, 0600); e != nil {
			return e
		}
		return os.Rename("next.json", "run.json")
	}
	if e = save(p.Prefixes); e != nil {
		return e
	}
	b, e := exec.Command(`.\zakopw.exe`, "render", "run.json").Output()
	if e != nil {
		return e
	}
	if e = os.WriteFile("capture.json", b, 0600); e != nil {
		return e
	}
	note("PROBE pid=%d", os.Getpid())
	var keep []net.Conn
	for _, h := range []string{"10.77.0.21", "fd77::21"} {
		for _, n := range []string{"tcp", "udp"} {
			c, e := net.DialTimeout(n, net.JoinHostPort(h, "39091"), 10*time.Second)
			if e != nil {
				bad("keep %s %s %v", n, h, e)
				continue
			}
			keep = append(keep, c)
			defer c.Close()
		}
	}
	batch := func(phase string) {
		snapshot(phase)
		for _, c := range keep {
			exchange(phase, "existing-"+c.LocalAddr().Network(), c.RemoteAddr().String(), c)
		}
		for _, h := range []string{"10.77.0.20", "10.77.0.21", "fd77::20", "fd77::21"} {
			probe(phase, h)
		}
	}
	batch("before")
	core, e := start("core.log", `.\bin\sing-box.exe`, "run", "-c", "capture.json")
	if e != nil {
		return e
	}
	defer func() {
		if core != nil {
			core.stop()
		}
	}()
	ready := wait(func() bool {
		if !core.alive() {
			return true
		}
		n, e := net.InterfaceByName(policy.Adapter)
		if e != nil {
			return false
		}
		addrs, _ := n.Addrs()
		if len(addrs) < 2 {
			return false
		}
		note("TUN if=%d name=%s addresses=%v", n.Index, n.Name, addrs)
		return true
	})
	if !ready || !core.alive() {
		return fmt.Errorf("TUN startup failed")
	}
	time.Sleep(4 * time.Second)
	snapshot("tun-only")
	ctrl, e := start("controller.log", `.\zakopw.exe`, "lab-routes", "run.json")
	if e != nil {
		return e
	}
	defer func() {
		if ctrl != nil {
			ctrl.stop()
		}
	}()
	if !wait(func() bool { return !ctrl.alive() || hasRoute("fd77::20/128") }) || !ctrl.alive() {
		return fmt.Errorf("routes failed")
	}
	batch("active")
	resolver := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, n, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, n, "127.0.0.1:15353")
	}}
	for _, name := range []string{"plain.example.test", "control.example.test", "voice.example.test"} {
		for _, family := range []string{"ip4", "ip6"} {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			ips, e := resolver.LookupNetIP(ctx, family, name+".")
			cancel()
			note("DNS %s %s %v result=%v", name, family, ips, e)
			if e != nil || len(ips) != 1 {
				failed = true
				continue
			}
			probe(name, ips[0].Unmap().String())
		}
	}
	if !ctrl.alive() {
		return fmt.Errorf("controller stopped")
	}
	if e = save([]string{"fd77::20"}); e != nil {
		return e
	}
	if !wait(func() bool { return !hasRoute("10.77.0.20/32") }) {
		return fmt.Errorf("remove timeout")
	}
	snapshot("removed")
	probe("removed", "10.77.0.20")
	if e = save([]string{"10.77.0.20/31", "fd77::20/127"}); e != nil {
		return e
	}
	if !wait(func() bool { return hasRoute("10.77.0.20/31") && hasRoute("fd77::20/127") }) {
		return fmt.Errorf("CIDR timeout")
	}
	snapshot("cidr")
	for _, h := range []string{"10.77.0.20", "10.77.0.21", "fd77::20", "fd77::21"} {
		probe("cidr", h)
	}
	if e = save(p.Prefixes); e != nil {
		return e
	}
	if !wait(func() bool {
		return hasRoute("10.77.0.20/32") && !hasRoute("10.77.0.20/31") && !hasRoute("fd77::20/127")
	}) {
		return fmt.Errorf("restore timeout")
	}
	batch("restored")
	ctrl.stop()
	ctrl = nil
	snapshot("controller-off")
	core.stop()
	core = nil
	time.Sleep(4 * time.Second)
	batch("after")
	return nil
}
