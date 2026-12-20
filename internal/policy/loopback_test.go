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
	exe := os.Getenv("ZAKOPW_XRAY_VALIDATE")
	if exe == "" {
		t.Skip("set ZAKOPW_XRAY_VALIDATE to enable loopback integration")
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
	core := p.testCore(15353)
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
	for name, c := range map[string]Object{"global": g.testCore(53), "selective": core} {
		if out, e := exec.Command(exe, "run", "-test", "-c", write(name, c)).CombinedOutput(); e != nil {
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
	in := core["inbounds"].([]Object)
	core["inbounds"] = []Object{in[1], {"protocol": "socks", "tag": "capture", "listen": host, "port": 15354, "settings": Object{"udp": true, "ip": host}, "sniffing": in[0]["sniffing"]},
		{"protocol": "socks", "tag": "local", "listen": host, "port": 15355, "settings": Object{"udp": true, "ip": host}}}
	out := core["outbounds"].([]Object)
	out[0]["settings"] = Object{"address": host, "port": 15355}
	rules := core["routing"].(Object)["rules"].([]Object)[:1]
	for network, addr := range map[string]string{"tcp": tcp.Addr().String(), "udp": udp.LocalAddr().String()} {
		out = append(out, Object{"protocol": "freedom", "tag": network, "settings": Object{"redirect": addr}})
		rules = append(rules, Object{"type": "field", "inboundTag": []string{"local"}, "domain": []string{"full:voice.example.test"}, "network": network, "outboundTag": network})
	}
	core["outbounds"] = append(out, Object{"protocol": "blackhole", "tag": "reject"})
	core["routing"].(Object)["rules"] = append(rules, Object{"type": "field", "inboundTag": []string{"local"}, "outboundTag": "reject"})
	dns := core["dns"].(Object)
	dns["servers"] = dns["servers"].([]Object)[:1]
	dns["hosts"] = Object{
		"games.example.test": "203.0.113.90", "plain.example.test": "198.51.100.8", "child.auth.example.test": "203.0.113.93", "notcdn.example.test": "203.0.113.91", "child.voice.example.test": "203.0.113.92"}
	for _, i := range core["inbounds"].([]Object) {
		if i["listen"] != host || i["protocol"] == "tun" {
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
	var fake netip.Addr
	for _, tc := range []struct {
		name, network, want string
		hit                 bool
	}{
		{"voice.example.test", "ip4", Fake4, true}, {"voice.example.test", "ip6", Fake6, true},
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
		if tc.name == "voice.example.test" && tc.network == "ip4" && len(ips) == 1 {
			fake = ips[0].Unmap()
		}
		if e != nil || len(ips) != 1 || !netip.MustParsePrefix(tc.want).Contains(ips[0].Unmap()) || p.Routes.Contains(ips[0].Unmap()) != tc.hit {
			t.Errorf("%+v => %v %v", tc, ips, e)
		}
	}
	if !netip.MustParsePrefix(Fake4).Contains(fake) {
		t.Fatal("missing FakeIP")
	}
	addr := append([]byte{1}, fake.AsSlice()...)
	addr = append(addr, byte(port>>8), byte(port))
	for _, command := range []byte{1, 3} {
		ctl, e := net.DialTimeout("tcp4", host+":15354", time.Second)
		if e != nil {
			t.Fatal(e)
		}
		defer ctl.Close()
		ctl.SetDeadline(time.Now().Add(4 * time.Second))
		if _, e = ctl.Write([]byte{5, 1, 0}); e != nil {
			t.Fatal(e)
		}
		var reply [10]byte
		if _, e = io.ReadFull(ctl, reply[:2]); e != nil || reply[0] != 5 || reply[1] != 0 {
			t.Fatal(e, reply)
		}
		target := addr
		if command == 3 {
			target = []byte{1, 0, 0, 0, 0, 0, 0}
		}
		if _, e = ctl.Write(append([]byte{5, command, 0}, target...)); e != nil {
			t.Fatal(e)
		}
		if _, e = io.ReadFull(ctl, reply[:]); e != nil || reply[1] != 0 || reply[3] != 1 {
			t.Fatal(e, reply)
		}
		msg := []byte("loopback echo")
		if command == 1 {
			if _, e = ctl.Write(msg); e != nil {
				t.Fatal(e)
			}
			buf := make([]byte, len(msg))
			if _, e = io.ReadFull(ctl, buf); e != nil || !bytes.Equal(buf, msg) {
				t.Fatal("TCP", e)
			}
		} else {
			conn, e := net.DialTimeout("udp4", fmt.Sprintf("%s:%d", host, int(reply[8])*256+int(reply[9])), time.Second)
			if e != nil {
				t.Fatal(e)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(4 * time.Second))
			if _, e = conn.Write(append(append([]byte{0, 0, 0}, addr...), msg...)); e != nil {
				t.Fatal(e)
			}
			var buf [512]byte
			if n, e := conn.Read(buf[:]); e != nil || n < 10 || !bytes.HasSuffix(buf[:n], msg) {
				t.Fatal("UDP", n, e)
			}
		}
	}
}
