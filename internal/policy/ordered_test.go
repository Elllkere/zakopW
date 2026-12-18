package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"
	"time"
)

func orderedConfig(rules ...Rule) Config {
	return Config{Mode: "selective", Resolver: netip.MustParseAddr("10.0.2.3"), Server: netip.MustParseAddrPort("10.0.2.2:1080"), Rules: rules}
}
func TestDirectExceptions(t *testing.T) {
	p, e := Compile(orderedConfig(
		Rule{Action: "block", Prefixes: []string{"203.0.113.10"}},
		Rule{Action: "direct", Prefixes: []string{"203.0.113.0/25", "2001:db8::1"}},
		Rule{Action: "proxy", Prefixes: []string{"203.0.113.0/24", "2001:db8::/124"}},
	))
	if e != nil {
		t.Fatal(e)
	}
	for addr, want := range map[string]bool{"203.0.113.10": true, "203.0.113.11": false, "203.0.113.128": true, "203.0.114.1": false, "2001:db8::1": false, "2001:db8::2": true, "2001:db8::11": false} {
		if p.Routes.Contains(netip.MustParseAddr(addr)) != want {
			t.Fatal(addr, p.Routes)
		}
	}
}
func TestRuleOrder(t *testing.T) {
	a := Rule{Action: "direct", Prefixes: []string{"203.0.113.0/24"}}
	b := Rule{Action: "block", Prefixes: a.Prefixes, Domains: []string{".example.org"}, Processes: []string{"Discord.exe"}}
	p, e := Compile(orderedConfig(a, b))
	if e != nil {
		t.Fatal(e)
	}
	rows := p.Core()["route"].(Object)["rules"].([]Object)
	if rows[1]["action"] != "resolve" || rows[2]["outbound"] != "bypass" || rows[3]["action"] != "reject" {
		t.Fatal(rows)
	}
	expr := regexp.MustCompile(rows[3]["process_path_regex"].([]string)[0])
	if !expr.MatchString("C:\\Apps\\DISCORD.EXE") || expr.MatchString("C:\\NotDiscord.exe") || expr.MatchString("DiscordXexe") {
		t.Fatal(expr)
	}
	if len(p.ProcessNames) != 1 || len(p.Apps()) != 0 || len(p.Suffix) != 1 {
		t.Fatal(p)
	}
	if p.Routes.Contains(netip.MustParseAddr("203.0.113.1")) {
		t.Fatal("shadowed subnet must stay on the original route")
	}
	reversed, e := Compile(orderedConfig(b, a))
	if e != nil {
		t.Fatal(e)
	}
	if reversed.Core()["route"].(Object)["rules"].([]Object)[1]["action"] != "reject" {
		t.Fatal("order not applied")
	}
	for _, bad := range []Rule{{Action: "block"}, {Action: "whatever", Domains: b.Domains}, {Action: "direct", Domains: []string{"equal:goog"}}, {Action: "proxy", Processes: []string{"..\\bad.exe"}}, {Action: "block", Processes: []string{"SING-BOX.exe"}}} {
		if _, e := Compile(orderedConfig(bad)); e == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

// Use the real sing-box matcher. Only local direct listeners are started,
// and both outbound labels point to distinct loopback response fixtures.
func TestOrderedLoopback(t *testing.T) {
	exe := os.Getenv("SING_BOX")
	if exe == "" {
		t.Skip("requires sing-box")
	}
	p, e := Compile(orderedConfig(
		Rule{Action: "block", Domains: []string{"equal:bad.example.org", "*.sub.test", "goog", "starts:ads.", "ends:.tracker"}, Prefixes: []string{"203.0.113.3"}},
		Rule{Action: "direct", Domains: []string{".example.org", "equal:sub.test"}, Prefixes: []string{"203.0.113.0/24"}},
		Rule{Action: "proxy", Domains: []string{".test.example", "app.other.test"}, Prefixes: []string{"203.0.113.0/24", "198.51.100.0/24"}, Processes: []string{"Discord.exe"}},
		Rule{Action: "block", Domains: []string{"notexample.org", "child.bad.example.org", "app.other.test", "abc.test.example"}},
		Rule{Action: "direct", Processes: []string{filepath.Base(os.Args[0])}, Domains: []string{"other.test"}, Prefixes: []string{"203.0.114.1"}},
	))
	if e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	write := func(name string, v Object) string {
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		path := filepath.Join(dir, name)
		if e = os.WriteFile(path, b, 0600); e != nil {
			t.Fatal(e)
		}
		return path
	}
	set, _ := p.DomainSet()
	write(DomainFile, set)
	check := exec.Command(exe, "check", "-c", write("full.json", p.SystemDNSCore()))
	check.Dir = dir
	if out, e := check.CombinedOutput(); e != nil {
		t.Fatalf("%v %s", e, out)
	}
	listen := func() net.Listener {
		l, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		return l
	}
	fixture := func(name string) int {
		l := listen()
		t.Cleanup(func() { l.Close() })
		go func() {
			for {
				c, e := l.Accept()
				if e != nil {
					return
				}
				fmt.Fprint(c, name)
				c.Close()
			}
		}()
		return l.Addr().(*net.TCPAddr).Port
	}
	ports := map[string]int{"bypass": fixture("direct"), "upstream": fixture("proxy")}
	core := p.Core()
	route := core["route"].(Object)
	delete(route, "auto_detect_interface")
	for _, row := range route["rules"].([]Object) {
		if row["action"] == "route" {
			row["override_address"] = "127.0.0.1"
			row["override_port"] = ports[row["outbound"].(string)]
		}
	}
	core["outbounds"] = []Object{{"tag": "upstream", "type": "direct"}, {"tag": "bypass", "type": "direct"}}
	cases := []struct{ dest, want string }{
		{"203.0.113.10", "direct"}, {"203.0.113.3", ""}, {"198.51.100.20", "proxy"},
		{"example.org", "direct"}, {"child.bad.example.org", "direct"}, {"bad.example.org", ""}, {"notexample.org", ""},
		{"sub.test", "direct"}, {"x.sub.test", ""}, {"abc.test.example", "proxy"}, {"app.other.test", "proxy"},
		{"198.51.101.1", "direct"}, {"abcgoogle.test", ""}, {"ads.site.test", ""}, {"x.metrics.tracker", ""}, {"notads.site.test", "direct"},
	}
	hosts := Object{}
	var in []Object
	var endpoints []string
	var held []net.Listener
	for i, test := range cases {
		if _, e := netip.ParseAddr(test.dest); e != nil {
			hosts[test.dest] = "10.11.12.13"
		}
		l := listen()
		held = append(held, l)
		endpoints = append(endpoints, l.Addr().String())
		in = append(in, Object{"tag": fmt.Sprint(i), "type": "direct", "listen": "127.0.0.1", "listen_port": l.Addr().(*net.TCPAddr).Port, "override_address": test.dest, "override_port": 1})
	}
	core["inbounds"] = in
	core["dns"] = Object{"servers": []Object{{"type": "hosts", "tag": "real", "predefined": hosts}}, "final": "real"}
	route["rules"] = append(route["rules"].([]Object), Object{"action": "reject"})
	cmd := exec.Command(exe, "run", "-c", write("loop.json", core))
	cmd.Dir = dir
	var log bytes.Buffer
	cmd.Stdout = &log
	cmd.Stderr = &log
	for _, l := range held {
		l.Close()
	}
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() {
		cmd.Process.Kill()
		cmd.Wait()
		if t.Failed() {
			t.Log(log.String())
		}
	}()
	for i, test := range cases {
		var conn net.Conn
		for until := time.Now().Add(3 * time.Second); time.Now().Before(until); {
			conn, e = net.DialTimeout("tcp4", endpoints[i], 300*time.Millisecond)
			if e == nil {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if e != nil {
			t.Fatal(e)
		}
		conn.SetDeadline(time.Now().Add(2 * time.Second))
		var buf [32]byte
		n, err := conn.Read(buf[:])
		conn.Close()
		if got := string(buf[:n]); got != test.want || os.IsTimeout(err) {
			t.Errorf("%s got %q want %q (%v)", test.dest, got, test.want, err)
		}
	}
}
