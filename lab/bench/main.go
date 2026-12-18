// Guest-only workload. No network configuration or public endpoints.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"golang.org/x/sys/windows"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"
	"unsafe"
)

var kernel = windows.NewLazySystemDLL("kernel32.dll")
var counter = kernel.NewProc("QueryPerformanceCounter")
var systemTimes = kernel.NewProc("GetSystemTimes")
var frequency = readTick(kernel.NewProc("QueryPerformanceFrequency"))

func readTick(proc *windows.LazyProc) int64 {
	var val int64
	if ok, _, e := proc.Call(uintptr(unsafe.Pointer(&val))); ok == 0 {
		panic(e)
	}
	return val
}
func tick() int64              { return readTick(counter) }
func micros(delta int64) int64 { return delta * 1000000 / frequency }
func cpu() (busy, total int64) {
	var idle, k, user int64
	if ok, _, e := systemTimes.Call(uintptr(unsafe.Pointer(&idle)), uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(&user))); ok == 0 {
		panic(e)
	}
	return k + user - idle, k + user
}

type sample struct {
	ID, Local                 string
	DNS, TCP, TLS, TTFB, Body int64 // microseconds. TTFB starts before TCP connect.
	Bytes                     int64
}
type record struct {
	Busy, Total, Hz int64
	Label           string
	Family          int
	Web             []sample
	UDP             string
	RTT             []int64
}

func must(e error) {
	if e != nil {
		panic(e)
	}
}
func fetch(id string, fam int, dst netip.AddrPort, bulk bool, cfg *tls.Config) sample {
	s := sample{ID: id}
	if !bulk {
		start := tick()
		ctx, stop := context.WithTimeout(context.Background(), 4*time.Second)
		ips, e := net.DefaultResolver.LookupNetIP(ctx, fmt.Sprintf("ip%d", fam), id+".perf.test.")
		stop()
		s.DNS = micros(tick() - start)
		if e != nil || len(ips) != 1 || ips[0].Unmap() != dst.Addr() {
			panic(fmt.Sprintf("DNS %s %v %v", id, ips, e))
		}
	}
	start := tick()
	c, e := net.DialTimeout("tcp", dst.String(), 5*time.Second)
	must(e)
	defer c.Close()
	connected := tick()
	s.TCP = micros(connected - start)
	s.Local = c.LocalAddr().String()
	must(c.SetDeadline(time.Now().Add(40 * time.Second)))
	t := tls.Client(c, cfg)
	defer t.Close()
	must(t.Handshake())
	s.TLS = micros(tick() - connected)
	_, e = fmt.Fprintf(t, "GET /%s HTTP/1.1\r\nHost: bench.perf.test\r\nConnection: close\r\n\r\n", id)
	must(e)
	br := bufio.NewReader(t)
	_, e = br.Peek(1)
	must(e)
	first := tick()
	s.TTFB = micros(first - start)
	res, e := http.ReadResponse(br, nil)
	must(e)
	s.Bytes, e = io.Copy(io.Discard, res.Body)
	s.Body = micros(tick() - first)
	must(e)
	must(res.Body.Close())
	expected := int64(1024)
	if bulk {
		expected = 4 << 20
	}
	if res.StatusCode != 200 || s.Bytes != expected {
		panic("short response")
	}
	return s
}
func run(label string, fam int, cfg *tls.Config, warm bool) record {
	result := record{Label: label, Family: fam}
	busy, total := cpu()
	dst := netip.MustParseAddrPort("203.0.113.23:443")
	if fam == 6 {
		dst = netip.MustParseAddrPort("[2001:db8:77::23]:443")
	}
	prefix := fmt.Sprintf("%s-%d", label, fam)
	n, u := 12, 100
	if warm {
		n, u = 2, 5
	}
	for i := 0; i < n; i++ {
		result.Web = append(result.Web, fetch(fmt.Sprintf("%s-%02d", prefix, i), fam, dst, false, cfg))
	}
	c, e := net.DialTimeout("udp", dst.String(), 4*time.Second)
	must(e)
	defer c.Close()
	result.UDP = c.LocalAddr().String()
	b := make([]byte, 128)
	for seq := -1; seq < u; seq++ {
		var packet [96]byte
		copy(packet[:], fmt.Sprintf("PERF%s-%03d", prefix, seq))
		start := time.Now()
		must(c.SetDeadline(start.Add(300 * time.Millisecond)))
		sent := tick()
		_, e = c.Write(packet[:])
		must(e)
		rtt := int64(-1)
		for {
			k, err := c.Read(b)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					break
				}
				panic(err)
			}
			if bytes.Equal(b[:k], packet[:]) {
				rtt = micros(tick() - sent)
				break
			}
		}
		if seq >= 0 {
			result.RTT = append(result.RTT, rtt)
		}
		time.Sleep(time.Until(start.Add(10 * time.Millisecond)))
	}
	if !warm {
		result.Web = append(result.Web, fetch(prefix+"-bulk", fam, dst, true, cfg))
	}
	endBusy, endTotal := cpu()
	result.Busy, result.Total, result.Hz = endBusy-busy, endTotal-total, frequency
	return result
}
func main() {
	if len(os.Args) != 3 || os.Getenv("COMPUTERNAME") != "ZAKOPW-LAB" {
		panic("guest only")
	}
	_, e := os.Stat("guest.marker")
	must(e)
	pem, e := os.ReadFile("perf.pem")
	must(e)
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		panic("missing bench certificate")
	}
	cfg := &tls.Config{RootCAs: pool, ServerName: "bench.perf.test", MinVersion: tls.VersionTLS13}
	mode := os.Args[2]
	rounds := 3
	if mode == "warm" {
		rounds = 1
	}
	for j := 0; j < rounds; j++ {
		for k := 0; k < 2; k++ {
			fam := 4 + 2*((k+j)%2)
			r := run(fmt.Sprintf("%s%d", os.Args[1], j), fam, cfg, mode == "warm")
			data, e := json.Marshal(r)
			must(e)
			fmt.Printf("SAMPLE %s\n", data)
		}
	}
}
