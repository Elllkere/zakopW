package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	dns "golang.org/x/net/dns/dnsmessage"
	"zakopw/internal/policy"
)

func TestLocalDNSStall(t *testing.T) {
	var calls atomic.Int32
	stalled := monitorLocalDNS(t.Context(), time.Millisecond, func(context.Context) bool {
		return calls.Add(1) == 3 // Two misses, recovery, then three consecutive misses.
	})
	select {
	case <-stalled:
		if calls.Load() != 6 {
			t.Fatal("unexpected failure count", calls.Load())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("unresponsive resolver was not detected")
	}
}

func TestLocalDNSCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stalled := monitorLocalDNS(ctx, time.Millisecond, func(context.Context) bool {
		cancel()
		return false
	})
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("probe did not start")
	}
	select {
	case <-stalled:
		t.Fatal("cancellation reported as a DNS failure")
	case <-time.After(30 * time.Millisecond):
	}
}

func trialDNSConfig(t *testing.T, mode string, d policy.DNSSettings) policy.Object {
	t.Helper()
	p := policy.Plan{Config: policy.Config{Mode: mode, DNS: d, Resolver: netip.MustParseAddr("10.0.2.3")},
		Proxy: policy.Object{"protocol": "vless", "tag": "upstream"}, Exact: []string{"fake.test"}}
	cfg, _, err := coreConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	cfg["outbounds"].([]policy.Object)[0] = policy.Object{"protocol": "blackhole", "tag": "upstream"}
	return cfg
}

func TestTrialDNSConfig(t *testing.T) {
	type obj = policy.Object
	for _, mode := range []string{"global", "selective"} {
		for _, proto := range []string{"udp", "tcp", "tls", "https"} {
			for _, route := range []string{"direct", "proxy"} {
				d := policy.DNSSettings{Protocol: proto, Route: route, Provider: "google", Fallback: true}
				cfg := trialDNSConfig(t, mode, d)
				res := cfg["dns"].(obj)
				servers := res["servers"].([]obj)
				if mode == "selective" {
					if servers[0]["address"] != "fakedns" || servers[0]["skipFallback"] != true {
						t.Fatal("FakeDNS priority")
					}
					servers = servers[1:]
				}
				if len(servers) != 2 || servers[0]["timeoutMs"] != 2000 || servers[1]["timeoutMs"] != nil || res["enableParallelQuery"] != false {
					t.Fatal(res)
				}
				rows := cfg["routing"].(obj)["rules"].([]obj)
				for i, server := range servers {
					rule := rows[i+1]
					if rule["inboundTag"].([]string)[0] != server["tag"] || servers[0]["tag"] == servers[1]["tag"] {
						t.Fatal(rows)
					}
					if proto == "tls" || proto == "https" {
						exit := cfg["outbounds"].([]obj)[i+2]
						stream := exit["streamSettings"].(obj)
						tls := stream["tlsSettings"].(obj)
						if rule["outboundTag"] != exit["tag"] || stream["security"] != "tls" || tls["serverName"] == "" || tls["disableSystemRoot"] != true || (stream["sockopt"] != nil) != (route == "proxy") {
							t.Fatal(exit)
						}
					} else if (route == "direct" && rule["outboundTag"] != "direct") || (route == "proxy" && rule["outboundTag"] != "upstream") {
						t.Fatal(rule)
					}
				}
				if core := os.Getenv("ZAKOPW_XRAY_VALIDATE"); core != "" {
					b, err := json.Marshal(cfg)
					if err != nil {
						t.Fatal(err)
					}
					cmd := exec.Command(core, "run", "-test", "-config", "stdin:", "-format", "json")
					cmd.Stdin = bytes.NewReader(validationRoots(core, b))
					if output, err := cmd.CombinedOutput(); err != nil {
						t.Fatalf("%s %s %s: %v %s", mode, proto, route, err, output)
					}
				}
			}
		}
	}
	cfg := trialDNSConfig(t, "global", policy.DNSSettings{Protocol: "system"})
	if cfg["dns"].(obj)["servers"].([]obj)[0]["address"] != "10.0.2.3" || cfg["routing"].(obj)["rules"].([]obj)[1]["outboundTag"] != "direct" {
		t.Fatal("system resolver")
	}
	d := policy.DNSSettings{Protocol: "https", Provider: "custom:Test", Route: "direct", Custom: []policy.DNSProvider{
		{Name: "Test", Protocol: "https", Address: "https://dns.test:4443/dns%2Fquery", IP: "2001:db8::1"},
	}}
	cfg = trialDNSConfig(t, "global", d)
	exit := cfg["outbounds"].([]obj)[2]
	if cfg["dns"].(obj)["servers"].([]obj)[0]["address"] != "h2c://dns.test:4443/dns%2Fquery" || exit["settings"].(obj)["redirect"] != "[2001:db8::1]:4443" || exit["streamSettings"].(obj)["tlsSettings"].(obj)["serverName"] != "dns.test" {
		t.Fatal(exit)
	}
	d.Custom[0].IP = ""
	if _, _, _, err := (policy.Plan{Config: policy.Config{DNS: d}}).XrayDNS(); err != policy.ErrDNSIP {
		t.Fatal("missing direct pin", err)
	}
	d.Route = "proxy"
	cfg = trialDNSConfig(t, "global", d)
	if cfg["outbounds"].([]obj)[2]["settings"].(obj)["redirect"] != "dns.test:4443" {
		t.Fatal("remote name lost")
	}
}

// Replace the TUN with only the loopback DNS listener before starting the
// synthetic fixture. No Windows DNS policy, system resolver or proxy is used.
func startTrialDNS(t *testing.T, cfg policy.Object) string {
	t.Helper()
	core := os.Getenv("ZAKOPW_XRAY_VALIDATE")
	if core == "" {
		t.Skip("set ZAKOPW_XRAY_VALIDATE")
	}
	// Windows allocates ephemeral ports independently for TCP and UDP.
	// A free TCP port may already belong to a different UDP listener.
	var address string
	in := cfg["inbounds"].([]policy.Object)[1]
	for range 32 {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		udp, err := net.ListenPacket("udp4", listener.Addr().String())
		listener.Close()
		if err != nil {
			continue
		}
		address = udp.LocalAddr().String()
		in["port"] = udp.LocalAddr().(*net.UDPAddr).Port
		udp.Close()
		break
	}
	if address == "" {
		t.Fatal("no shared loopback port")
	}
	if in["listen"] != "127.0.0.1" || in["protocol"] != "dokodemo-door" {
		t.Fatal(in)
	}
	in["settings"].(policy.Object)["address"] = "127.0.0.1"
	cfg["inbounds"] = []policy.Object{in}
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(core, "run", "-config", "stdin:", "-format", "json")
	cmd.Stdin = bytes.NewReader(b)
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	// Wait for a local FakeDNS answer before sending the single query that
	// exercises TLS or fallback. Do not retry the actual assertion.
	ready := dns.Message{Header: dns.Header{ID: 90, RecursionDesired: true}, Questions: []dns.Question{{Name: dns.MustNewName("fake.test."), Type: dns.TypeA, Class: dns.ClassINET}}}
	probe, err := ready.Pack()
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp4", address, 50*time.Millisecond)
		if err == nil {
			c.Close()
			udp, err := net.Dial("udp4", address)
			if err != nil {
				t.Fatal(err)
			}
			udp.SetDeadline(time.Now().Add(250 * time.Millisecond))
			_, err = udp.Write(probe)
			var b [1500]byte
			n, readErr := udp.Read(b[:])
			udp.Close()
			var reply dns.Message
			if err == nil && readErr == nil && reply.Unpack(b[:n]) == nil && reply.Response && reply.ID == ready.ID && len(reply.Answers) == 1 {
				return address
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("DNS listener unavailable")
	return ""
}

func queryTrialDNS(t *testing.T, address, name string, qtype dns.Type) dns.Message {
	t.Helper()
	c, err := net.Dial("udp4", address)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(6 * time.Second))
	q := dns.Message{Header: dns.Header{ID: 91, RecursionDesired: true}, Questions: []dns.Question{{Name: dns.MustNewName(name + ".test."), Type: qtype, Class: dns.ClassINET}}}
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Write(wire); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 1500)
	n, err := c.Read(b)
	if err != nil {
		t.Fatal(name, err)
	}
	var reply dns.Message
	if reply.Unpack(b[:n]) != nil || !reply.Response || reply.ID != q.ID || len(reply.Questions) != 1 || reply.Questions[0] != q.Questions[0] {
		t.Fatal("invalid DNS reply", name)
	}
	return reply
}

// Both listeners use the same test certificate. Only the backup's name
// matches. The primary must see a TLS alert before receiving any DNS data.
func TestTrialDoTCertificate(t *testing.T) {
	if os.Getenv("ZAKOPW_XRAY_VALIDATE") == "" {
		t.Skip("set ZAKOPW_XRAY_VALIDATE")
	}
	fixture := httptest.NewTLSServer(nil)
	cert := fixture.TLS.Certificates[0]
	fixture.Close()
	roots := filepath.Join(t.TempDir(), "fixture.pem")
	if err := os.WriteFile(roots, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := trialDNSConfig(t, "selective", policy.DNSSettings{Protocol: "tls", Route: "direct", Provider: "google", Fallback: true})
	var rejected, answered atomic.Bool
	for i, server := range cfg["dns"].(policy.Object)["servers"].([]policy.Object)[1:] {
		ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"dot"}})
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		server["address"] = "tcp://" + ln.Addr().String()
		exit := cfg["outbounds"].([]policy.Object)[i+2]
		exit["settings"].(policy.Object)["redirect"] = ln.Addr().String()
		options := exit["streamSettings"].(policy.Object)["tlsSettings"].(policy.Object)
		options["certificates"].([]policy.Object)[0]["certificateFile"] = roots
		options["serverName"] = []string{"wrong.invalid", "127.0.0.1"}[i]
		go func() {
			c, err := ln.Accept()
			ln.Close()
			if err != nil {
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			conn := c.(*tls.Conn)
			if err := conn.Handshake(); err != nil {
				if i == 0 && conn.ConnectionState().ServerName == "wrong.invalid" {
					rejected.Store(true)
				}
				return
			}
			if i == 0 || conn.ConnectionState().NegotiatedProtocol != "dot" {
				return
			}
			var size uint16
			if binary.Read(c, binary.BigEndian, &size) != nil {
				return
			}
			b := make([]byte, size)
			var m dns.Message
			if _, err := io.ReadFull(c, b); err != nil || m.Unpack(b) != nil || len(m.Questions) != 1 {
				return
			}
			q := m.Questions[0]
			m.Response, m.RecursionAvailable, m.Additionals = true, true, nil
			m.Answers = []dns.Resource{{Header: dns.ResourceHeader{Name: q.Name, Type: dns.TypeA, Class: dns.ClassINET, TTL: 10}, Body: &dns.AResource{A: [4]byte{203, 0, 113, 2}}}}
			data, err := m.Pack()
			if err != nil {
				return
			}
			answered.Store(true)
			c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(data))), data...))
		}()
	}
	r := queryTrialDNS(t, startTrialDNS(t, cfg), "certificate", dns.TypeA)
	if !rejected.Load() || !answered.Load() || len(r.Answers) != 1 || r.Answers[0].Body.(*dns.AResource).A != [4]byte{203, 0, 113, 2} {
		t.Fatalf("rejected=%v answered=%v reply=%v", rejected.Load(), answered.Load(), r)
	}
}

func TestTrialDNSFallback(t *testing.T) {
	cfg := trialDNSConfig(t, "selective", policy.DNSSettings{Protocol: "udp", Provider: "google", Fallback: true, Route: "direct"})
	var hits [2]atomic.Int32
	for i, server := range cfg["dns"].(policy.Object)["servers"].([]policy.Object)[1:] {
		conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		server["address"], server["port"] = "127.0.0.1", conn.LocalAddr().(*net.UDPAddr).Port
		go func() {
			b := make([]byte, 1500)
			for {
				n, peer, err := conn.ReadFrom(b)
				if err != nil {
					return
				}
				var m dns.Message
				if m.Unpack(b[:n]) != nil || len(m.Questions) != 1 {
					continue
				}
				hits[i].Add(1)
				q := m.Questions[0]
				m.Response, m.RecursionAvailable, m.Additionals = true, true, nil
				switch {
				case i == 0 && q.Name.String() == "offline.test.":
					continue
				case i == 0 && q.Name.String() == "failure.test.":
					m.RCode = dns.RCodeServerFailure
				case i == 0 && q.Name.String() == "negative.test.":
					m.RCode = dns.RCodeNameError
				case i == 0 && q.Name.String() == "empty.test.":
				case q.Type == dns.TypeTXT:
					if i == 0 && q.Name.String() == "wrong.test." {
						m.ID++
					}
					m.Answers = []dns.Resource{{Header: dns.ResourceHeader{Name: q.Name, Type: q.Type, Class: dns.ClassINET, TTL: 10}, Body: &dns.TXTResource{TXT: []string{"fixture", "answer"}}}}
				case q.Type == dns.TypeSRV:
					m.Answers = []dns.Resource{{Header: dns.ResourceHeader{Name: q.Name, Type: q.Type, Class: dns.ClassINET, TTL: 10}, Body: &dns.SRVResource{Target: dns.MustNewName("server.test."), Port: 443}}}
				default:
					m.Answers = []dns.Resource{{Header: dns.ResourceHeader{Name: q.Name, Type: dns.TypeA, Class: dns.ClassINET, TTL: 10}, Body: &dns.AResource{A: [4]byte{203, 0, 113, byte(i + 1)}}}}
				}
				if reply, err := m.Pack(); err == nil {
					conn.WriteTo(reply, peer)
				}
			}
		}()
	}
	address := startTrialDNS(t, cfg)
	for _, name := range []string{"fake", "negative", "empty", "wrong", "failure", "offline"} {
		a, b := hits[0].Load(), hits[1].Load()
		r := queryTrialDNS(t, address, name, dns.TypeTXT)
		backup := name == "wrong" || name == "failure" || name == "offline"
		if hits[0].Load() != a+1 || (hits[1].Load() != b) != backup {
			t.Fatal("TXT resolver", name)
		}
		if name == "negative" || name == "empty" {
			if len(r.Answers) != 0 || (r.RCode == dns.RCodeNameError) != (name == "negative") {
				t.Fatal("TXT negative", name)
			}
		} else if r.RCode != dns.RCodeSuccess || len(r.Answers) != 1 || r.Answers[0].Body.(*dns.TXTResource).TXT[1] != "answer" {
			t.Fatal("TXT response", name)
		}
	}
	srv := queryTrialDNS(t, address, "_service._tcp", dns.TypeSRV)
	if len(srv.Answers) != 1 || srv.Answers[0].Body.(*dns.SRVResource).Port != 443 {
		t.Fatal("SRV response", srv)
	}
	for _, name := range []string{"fake", "positive", "negative", "empty", "failure", "offline"} {
		t.Run(name, func(t *testing.T) {
			a, b := hits[0].Load(), hits[1].Load()
			r := queryTrialDNS(t, address, name, dns.TypeA)
			backup := name == "failure" || name == "offline"
			if (hits[0].Load() > a) != (name != "fake") || (hits[1].Load() > b) != backup {
				t.Errorf("unexpected requests primary=%d backup=%d", hits[0].Load()-a, hits[1].Load()-b)
			}
			if name == "negative" || name == "empty" {
				want := dns.RCodeSuccess
				if name == "negative" {
					want = dns.RCodeNameError
				}
				if r.RCode != want || len(r.Answers) != 0 {
					t.Fatal(r)
				}
				return
			}
			if len(r.Answers) != 1 || r.RCode != dns.RCodeSuccess {
				t.Fatal(r)
			}
			ip := r.Answers[0].Body.(*dns.AResource).A
			if name == "fake" {
				if !netip.MustParsePrefix(policy.Fake4).Contains(netip.AddrFrom4(ip)) {
					t.Fatal(ip)
				}
			} else {
				want := byte(1)
				if backup {
					want = 2
				}
				if ip != [4]byte{203, 0, 113, want} {
					t.Fatal(ip)
				}
			}
		})
	}
}
