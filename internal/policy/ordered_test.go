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

	"testing"
	"time"
)

func orderedConfig(rules ...Rule) Config {
	return Config{Mode: "selective", Resolver: netip.MustParseAddr("10.0.2.3"), Server: netip.MustParseAddrPort("10.0.2.2:1080"), Rules: rules}
}
func TestDisabledRules(t *testing.T) {
	first := Rule{Disabled: true, Action: "direct", Prefixes: []string{"203.0.113.1"}, Processes: []string{"app.exe"}}
	middle := Rule{Action: "proxy", Prefixes: first.Prefixes, Processes: first.Processes}
	last := Rule{Disabled: true, Action: "block", Domains: []string{"private.example"}, Processes: []string{"other.exe"}, Prefixes: []string{"10.0.2.2"}}
	p, err := Compile(orderedConfig(first, middle, last))
	if err != nil || len(p.Rules) != 1 || p.Rules[0].Action != "proxy" || len(p.Domains) != 0 ||
		len(p.ProcessNames) != 1 || p.ProcessNames[0] != "app.exe" || !p.Routes.Contains(netip.MustParseAddr("203.0.113.1")) {
		t.Fatal("disabled rule affected capture or priority", err)
	}
	wire, err := json.Marshal(p.Rules)
	if err != nil || bytes.Contains(wire, []byte("disabled")) {
		t.Fatal("unexpected service field", err)
	}
	p, err = Compile(orderedConfig(first, last))
	if err != nil || p.Rules == nil || len(p.Rules)+len(p.ProcessNames)+len(p.Routes)+len(p.Domains) != 0 {
		t.Fatal("all disabled must compile as empty ordered rules", err)
	}
	last.Disabled = false
	if _, err := Compile(orderedConfig(first, last)); err == nil {
		t.Fatal("activation must revalidate endpoint conflicts")
	}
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
	rows, resolve, bypass := p.XrayRules()
	if !resolve || !bypass || len(rows) != 5 || rows[0]["outboundTag"] != "bypass" || rows[1]["outboundTag"] != "reject" || rows[1]["process"].([]string)[0] != "Discord.exe" || rows[2]["domain"] == nil || rows[3]["ip"] == nil || rows[4]["outboundTag"] != "reject" {
		t.Fatal(rows)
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
	if rows, _, _ := reversed.XrayRules(); rows[0]["outboundTag"] != "reject" {
		t.Fatal("order not applied")
	}
	for _, bad := range []Rule{{Action: "block"}, {Action: "whatever", Domains: b.Domains}, {Action: "direct", Domains: []string{"equal:goog"}}, {Action: "proxy", Processes: []string{"..\\bad.exe"}}, {Action: "block", Processes: []string{"XrAy.exe"}}} {
		if _, e := Compile(orderedConfig(bad)); e == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

// Use the real Xray matcher. Only local direct listeners are started,
// and both outbound labels point to distinct loopback response fixtures.
func TestOrderedLoopback(t *testing.T) {
	exe := os.Getenv("ZAKOPW_XRAY_VALIDATE")
	if exe == "" {
		t.Skip("requires Xray")
	}
	p, e := Compile(orderedConfig(
		Rule{Action: "block", Domains: []string{"equal:bad.example.org", "*.sub.test", "goog", "starts:ads.", "ends:.tracker"}, ExcludedDomains: []string{"equal:ads.example.org", "starts:safe."}, Prefixes: []string{"203.0.113.3"}},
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
	check := exec.Command(exe, "run", "-test", "-c", write("full.json", p.testCore(53)))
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
	rows, _, _ := p.XrayRules()
	for _, row := range rows {
		delete(row, "inboundTag")
	}
	rows = append(rows, Object{"type": "field", "network": "tcp", "outboundTag": "reject"})
	out := []Object{{"tag": "reject", "protocol": "blackhole"}}
	for tag, port := range ports {
		out = append(out, Object{"tag": tag, "protocol": "freedom", "settings": Object{"redirect": fmt.Sprintf("127.0.0.1:%d", port)}})
	}
	core := Object{"outbounds": out, "routing": Object{"rules": rows}}
	cases := []struct{ dest, want string }{
		{"203.0.113.10", "direct"}, {"203.0.113.3", ""}, {"198.51.100.20", "proxy"},
		{"example.org", "direct"}, {"child.bad.example.org", "direct"}, {"bad.example.org", ""}, {"notexample.org", ""},
		{"ads.example.org", "direct"}, {"ads.other.example.org", ""}, {"safe.google.test", "direct"},
		{"sub.test", "direct"}, {"x.sub.test", ""}, {"abc.test.example", "proxy"}, {"app.other.test", "proxy"},
		{"198.51.101.1", "direct"}, {"abcgoogle.test", ""}, {"ads.site.test", ""}, {"x.metrics.tracker", ""}, {"notads.site.test", "direct"},
	}

	var in []Object
	var endpoints []string
	var held []net.Listener
	for i, test := range cases {

		l := listen()
		held = append(held, l)
		endpoints = append(endpoints, l.Addr().String())
		// This fixture reserves and probes TCP only. The same UDP port may
		// be unavailable on Windows even when the TCP listener succeeded.
		in = append(in, Object{"tag": fmt.Sprint(i), "protocol": "dokodemo-door", "listen": "127.0.0.1", "port": l.Addr().(*net.TCPAddr).Port, "settings": Object{"network": "tcp", "address": test.dest, "port": 1}})
	}
	core["inbounds"] = in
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

func TestProcessBypass(t *testing.T) {
	r := Rule{Action: "proxy", Processes: []string{"chrome.exe"}, ProcessBypass: []string{
		"domain:example.org", "203.0.113.1", "2001:db8::/32", "// ignored.example",
	}}
	p, err := Compile(orderedConfig(Rule{Action: "block", Prefixes: []string{"203.0.113.5"}}, r))
	if err != nil {
		t.Fatal(err)
	}
	rows, resolve, bypass := p.XrayRules()
	if resolve || !bypass || len(rows) != 4 || rows[0]["outboundTag"] != "reject" ||
		rows[3]["outboundTag"] != "upstream" || len(p.XrayDomains()) != 0 ||
		len(p.Routes) != 1 || len(p.ProcessNames) != 1 || len(r.ProcessBypass) != 4 {
		t.Fatal("scope or order changed", rows)
	}
	for _, row := range rows[1:3] {
		if row["outboundTag"] != "bypass" || row["process"].([]string)[0] != "chrome.exe" {
			t.Fatal(row)
		}
	}
	if d := rows[1]["domain"].([]string); len(d) != 1 || d[0] != "domain:example.org" || len(rows[2]["ip"].([]string)) != 2 {
		t.Fatal(rows)
	}
	for _, bad := range []Rule{
		{Action: "proxy", Domains: []string{"example.org"}, ProcessBypass: r.ProcessBypass},
		{Action: "block", Processes: r.Processes, ProcessBypass: r.ProcessBypass},
		{Action: "proxy", Processes: r.Processes, ProcessBypass: []string{"203.0.113.1/24"}},
		{Action: "proxy", Processes: r.Processes, ProcessBypass: []string{"bad:example"}},
	} {
		if _, err := Compile(orderedConfig(bad)); err == nil {
			t.Fatal("accepted invalid bypass", bad)
		}
	}
}
