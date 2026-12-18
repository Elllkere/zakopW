package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/websocket"
	"zakopw/internal/policy"
)

var roots = x509.NewCertPool()

func resolve4(name string, active bool) (string, error) {
	dns := "10.77.0.53:53"
	if active {
		dns = "127.0.0.1:15353"
	}
	r := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, n, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, n, dns)
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
	defer cancel()
	a, e := r.LookupNetIP(ctx, "ip4", name+".")
	if e != nil || len(a) != 1 {
		return "", fmt.Errorf("DNS %v %v", a, e)
	}
	return a[0].Unmap().String(), nil
}
func liveProbe(phase, mode, host string, active bool) (err error) {
	ip, e := resolve4(host, active)
	local := "-"
	status := "-"
	defer func() { note("LIVE %s %s %s %s %s %s result=%v", phase, mode, host, ip, local, status, err) }()
	if e != nil {
		return e
	}
	dst := net.JoinHostPort(ip, "443")
	cfg := &tls.Config{ServerName: host, RootCAs: roots}
	ctx, cancel := context.WithTimeout(context.Background(), 16*time.Second)
	defer cancel()
	if mode == "h3" {
		u, e := net.ListenUDP("udp4", nil)
		if e != nil {
			return e
		}
		defer u.Close()
		local = u.LocalAddr().String()
		tr := &http3.Transport{TLSClientConfig: cfg, QUICConfig: &quic.Config{DisablePathMTUDiscovery: true, InitialPacketSize: 1200, HandshakeIdleTimeout: 7 * time.Second},
			Dial: func(ctx context.Context, _ string, tc *tls.Config, qc *quic.Config) (*quic.Conn, error) {
				a := net.UDPAddrFromAddrPort(netip.MustParseAddrPort(dst))
				return quic.Dial(ctx, u, a, tc, qc)
			}}
		defer tr.Close()
		req, _ := http.NewRequestWithContext(ctx, "GET", "https://"+host+"/robots.txt", nil)
		resp, e := tr.RoundTrip(req)
		if e != nil {
			return e
		}
		defer resp.Body.Close()
		status = fmt.Sprintf("%s/%d/%s", resp.Proto, resp.StatusCode, resp.TLS.NegotiatedProtocol)
		if resp.ProtoMajor != 3 || resp.TLS.NegotiatedProtocol != "h3" || len(resp.TLS.VerifiedChains) == 0 {
			return fmt.Errorf("unverified HTTP/3")
		}
		_, e = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return e
	}
	raw, e := net.DialTimeout("tcp4", dst, 10*time.Second)
	if e != nil {
		return e
	}
	defer raw.Close()
	local = raw.LocalAddr().String()
	raw.SetDeadline(time.Now().Add(14 * time.Second))
	c := tls.Client(raw, cfg)
	if e = c.HandshakeContext(ctx); e != nil {
		return e
	}
	defer c.Close()
	if mode == "ws" {
		wc, e := websocket.NewConfig("wss://gateway.discord.gg/?v=10&encoding=json", "https://discord.com")
		if e != nil {
			return e
		}
		ws, e := websocket.NewClient(wc, c)
		if e != nil {
			return e
		}
		defer ws.Close()
		var hello struct {
			Op int
			D  struct {
				Interval int `json:"heartbeat_interval"`
			}
		}
		if e = websocket.JSON.Receive(ws, &hello); e != nil {
			return e
		}
		if hello.Op != 10 || hello.D.Interval <= 0 {
			return fmt.Errorf("missing gateway Hello")
		}
		status = fmt.Sprintf("Hello/op10/%dms", hello.D.Interval)
		return nil
	}
	path := "/robots.txt"
	if host == "discord.com" {
		path = "/api/v10/gateway"
	}
	req, _ := http.NewRequest("GET", "https://"+host+path, nil)
	req.Close = true
	if e = req.Write(c); e != nil {
		return e
	}
	resp, e := http.ReadResponse(bufio.NewReader(c), req)
	if e != nil {
		return e
	}
	defer resp.Body.Close()
	status = fmt.Sprintf("%s/%d", resp.Proto, resp.StatusCode)
	if host == "discord.com" {
		var v struct{ URL string }
		if e = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&v); e != nil {
			return e
		}
		if resp.StatusCode != 200 || v.URL != "wss://gateway.discord.gg" {
			return fmt.Errorf("unexpected gateway")
		}
		status += "/gateway-ok"
	}
	return nil
}

func livePhase(pool string, google bool, tests func()) error {
	cfg := policy.Config{Mode: "selective", Resolver: netip.MustParseAddr("10.77.0.53"), Server: netip.MustParseAddrPort("10.77.0.2:1080"), FakeIPv4: pool, Domains: []string{"discord.com", "gateway.discord.gg", "www.google.com", "cloudflare-quic.com"}}
	if !google {
		cfg.Domains = cfg.Domains[:2]
	}
	b, _ := json.Marshal(cfg)
	if e := os.WriteFile("online.json", b, 0600); e != nil {
		return e
	}
	out, e := exec.Command(`.\zakopw.exe`, "render", "online.json").Output()
	if e != nil {
		return e
	}
	if e = os.WriteFile("online-core.json", out, 0600); e != nil {
		return e
	}
	core, e := start("core.log", `.\bin\sing-box.exe`, "run", "-c", "online-core.json")
	if e != nil {
		return e
	}
	defer func() { core.stop(); time.Sleep(4 * time.Second) }()
	if !wait(func() bool {
		if !core.alive() {
			return true
		}
		nic, e := net.InterfaceByName(policy.Adapter)
		if e != nil {
			return false
		}
		addrs, _ := nic.Addrs()
		if len(addrs) < 2 {
			return false
		}
		note("TUN if=%d pool=%s", nic.Index, pool)
		return true
	}) || !core.alive() {
		return fmt.Errorf("TUN start")
	}
	time.Sleep(5 * time.Second)
	ctrl, e := start("controller.log", `.\zakopw.exe`, "lab-routes", "online.json")
	if e != nil {
		return e
	}
	defer ctrl.stop()
	if !wait(func() bool { return !ctrl.alive() || hasRoute(pool) }) || !ctrl.alive() {
		return fmt.Errorf("controller start")
	}
	snapshot(pool)
	tests()
	if !ctrl.alive() || !core.alive() || !hasRoute(pool) {
		return fmt.Errorf("lost routes")
	}
	return nil
}

func internet() error {
	b, e := os.ReadFile("roots.pem")
	if e != nil || !roots.AppendCertsFromPEM(b) {
		return fmt.Errorf("CA bundle %v", e)
	}
	if len(os.Args) == 3 && os.Args[2] == "-compare" {
		return compareQUIC()
	}
	suite := func(phase string) {
		active := phase == "active"
		for _, p := range [][2]string{{"tcp", "example.com"}, {"tcp", "discord.com"}, {"ws", "gateway.discord.gg"}, {"tcp", "www.cloudflare.com"}, {"h3", "www.google.com"}, {"h3", "cloudflare-quic.com"}, {"h3", "www.cloudflare.com"}, {"tcp", "www.microsoft.com"}} {
			liveProbe(phase, p[0], p[1], active)
		}
	}
	snapshot("before")
	suite("before")
	if e = livePhase(policy.RouterFake4, true, func() { liveProbe("overlap", "tcp", "www.cloudflare.com", true) }); e != nil {
		return e
	}
	snapshot("between")
	if e = livePhase(policy.Fake4, true, func() { suite("active") }); e != nil {
		return e
	}
	snapshot("after")
	for _, h := range []string{"example.com", "www.cloudflare.com", "discord.com"} {
		liveProbe("after", "tcp", h, false)
	}
	liveProbe("after", "h3", "www.google.com", false)
	note("DONE inspect LIVE results separately")
	return nil
}
