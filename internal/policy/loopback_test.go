package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Local integration only. Never pass a TUN inbound to "run" in tests.
func TestCoreLoopback(t *testing.T) {
	exe := os.Getenv("SING_BOX")
	if exe == "" {
		t.Skip("set SING_BOX to enable loopback integration")
	}
	p, err := Read("../../examples/selective.json")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, raw := range []string{"goog", "starts:ad.", "ends:.tracker", "equal:auth.example.test"} {
		x, e := parseExpression(raw)
		if e != nil {
			t.Fatal(e)
		}
		p.addDomain(x)
	}
	core := p.Core()
	write := func(name string, obj Object) string {
		b, e := json.Marshal(obj)
		if e != nil {
			t.Fatal(e)
		}
		f := filepath.Join(dir, name+".json")
		if e = os.WriteFile(f, b, 0600); e != nil {
			t.Fatal(e)
		}
		return f
	}
	g, err := Read("../../examples/global.json")
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]Object{"global": g.Core(), "selective": core} {
		if out, e := exec.Command(exe, "check", "-c", write(name, c)).CombinedOutput(); e != nil {
			t.Fatalf("%v %s", e, out)
		}
	}
	const host = "127.0.0.1"
	// TCP and UDP can have disjoint sets of available local ports.
	udp, e := net.ListenPacket("udp4", host+":0")
	if e != nil {
		t.Fatal(e)
	}
	defer udp.Close()
	tcp, e := net.Listen("tcp4", host+":0")
	if e != nil {
		t.Fatal(e)
	}
	defer tcp.Close()
	port := tcp.Addr().(*net.TCPAddr).Port
	go func() {
		c, e := tcp.Accept()
		if e == nil {
			defer c.Close()
			c.SetDeadline(time.Now().Add(10 * time.Second))
			io.Copy(c, c)
		}
	}()
	go func() {
		var b [64]byte
		n, a, e := udp.ReadFrom(b[:])
		if e == nil {
			udp.WriteTo(b[:n], a)
		}
	}()
	// Replace the upstream with an isolated SOCKS inbound restricted to the echo endpoint.
	in := core["inbounds"].([]Object)[1:]
	core["inbounds"] = append(in,
		Object{"type": "direct", "tag": "test", "listen": host, "listen_port": 15354, "override_address": "192.0.2.2", "override_port": port},
		Object{"type": "socks", "tag": "local", "listen": host, "listen_port": 15355})
	out := core["outbounds"].([]Object)
	out[0]["server"] = host
	out[0]["server_port"] = 15355
	core["outbounds"] = append(out, Object{"type": "direct", "tag": "echo"})
	route := core["route"].(Object)
	delete(route, "auto_detect_interface")
	route["rules"] = append(route["rules"].([]Object),
		Object{"inbound": "local", "network": "udp", "domain": "voice.example.test", "override_address": host, "port": port, "override_port": udp.LocalAddr().(*net.UDPAddr).Port, "action": "route", "outbound": "echo"},
		Object{"inbound": "local", "network": "tcp", "domain": "voice.example.test", "override_address": host, "port": port, "action": "route", "outbound": "echo"},
		Object{"inbound": "local", "action": "reject"})
	dns := core["dns"].(Object)
	dns["servers"].([]Object)[0] = Object{"type": "hosts", "tag": "real", "predefined": Object{
		"games.example.test": "203.0.113.90", "plain.example.test": "198.51.100.8", "child.auth.example.test": "203.0.113.93", "notcdn.example.test": "203.0.113.91", "child.voice.example.test": "203.0.113.92"}}
	for _, i := range core["inbounds"].([]Object) {
		if i["listen"] != host || i["type"] == "tun" {
			t.Fatal("unsafe test")
		}
	}
	var log bytes.Buffer
	cmd := exec.Command(exe, "run", "-c", write("loopback", core))
	cmd.Dir = dir
	cmd.Stdout = &log
	cmd.Stderr = &log
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cmd.Process.Kill()
		cmd.Wait()
		if t.Failed() {
			t.Log(log.String())
		}
	}()
	ready := false
	for range 100 {
		c, e := net.DialTimeout("tcp4", host+":15353", 50*time.Millisecond)
		if e == nil {
			c.Close()
			ready = true
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !ready {
		t.Fatal("no DNS listener")
	}
	resolver := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, n, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, n, host+":15353")
	}}
	for _, tc := range []struct {
		name, network, want string
		hit                 bool
	}{
		{"voice.example.test", "ip4", "192.0.2.2/32", true}, {"voice.example.test", "ip6", Fake6, true},
		{"a.games.example.test", "ip4", Fake4, true}, {"games.example.test", "ip4", "203.0.113.90/32", false},
		{"cdn.example.test", "ip4", Fake4, true}, {"a.cdn.example.test", "ip4", Fake4, true},
		{"notcdn.example.test", "ip4", "203.0.113.91/32", false}, {"child.voice.example.test", "ip4", "203.0.113.92/32", false},
		{"plain.example.test", "ip4", "198.51.100.8/32", true},
		{"abcgoogle.test", "ip4", Fake4, true}, {"ad.site.test", "ip4", Fake4, true}, {"x.tracker", "ip4", Fake4, true},
		{"auth.example.test", "ip4", Fake4, true}, {"child.auth.example.test", "ip4", "203.0.113.93/32", false},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		ips, e := resolver.LookupNetIP(ctx, tc.network, tc.name+".")
		cancel()
		t.Log(tc.name, ips)
		if e != nil || len(ips) != 1 || !netip.MustParsePrefix(tc.want).Contains(ips[0].Unmap()) || p.Routes.Contains(ips[0].Unmap()) != tc.hit {
			t.Errorf("%+v => %v %v", tc, ips, e)
		}
	}
	for _, n := range []string{"tcp4", "udp4"} {
		c, e := net.DialTimeout(n, host+":15354", time.Second)
		if e != nil {
			t.Fatal(e)
		}
		c.SetDeadline(time.Now().Add(3 * time.Second))
		msg := fmt.Sprintf("probe/%s", n)
		if _, e = c.Write([]byte(msg)); e != nil {
			t.Fatal(e)
		}
		b := make([]byte, len(msg))
		_, e = io.ReadFull(c, b)
		c.Close()
		if e != nil || string(b) != msg {
			t.Fatalf("%s echo: %v %q", n, e, b)
		}
		t.Log(n, "SOCKS echo OK")
	}
}
