package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// Fixed public resources, no cookies, no redirects. Emit only class codes.
func media() {
	const thumb = "/vi/dQw4w9WgXcQ/hqdefault.jpg"
	targets := []string{"www.youtube.com/", "i.ytimg.com" + thumb, "i1.ytimg.com" + thumb, "i9.ytimg.com" + thumb, "gateway.discord.gg/"}
	type result struct {
		i     int
		value string
	}
	c := make(chan result)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	for i, name := range []string{"www.youtube.com", "i.ytimg.com"} {
		go func() {
			v := udpProbe([]string{"youtube", "thumbnail"}[i], name)
			status := "fail"
			if v.Exit == "ok" {
				status = "ok"
			}
			c <- result{len(targets) + i, status}
		}()
	}
	go func() { c <- result{len(targets) + 2, sharedSTUN()} }()
	for i, url := range targets {
		go func() {
			host := strings.Split(url, "/")[0]
			ips, _ := net.DefaultResolver.LookupIPAddr(ctx, host)
			family := ""
			for _, a := range ips {
				code := "4"
				if a.IP.To4() == nil {
					code = "6"
				} else if b := a.IP.To4(); b[0] == 198 && b[1]&254 == 18 {
					code = "R"
				}
				if !strings.Contains(family, code) {
					family += code
				}
			}
			if i == 4 {
				c <- result{i, family}
				return
			}
			probe := func(network string) string {
				tr := transport()
				tr.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, network, addr)
				}
				req, _ := http.NewRequestWithContext(ctx, "GET", "https://"+url, nil)
				req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")
				r, e := client(tr, 9*time.Second).Do(req)
				if e != nil {
					if v, ok := e.(net.Error); ok && v.Timeout() {
						return "timeout"
					}
					return "error"
				}
				defer r.Body.Close()
				n, e := io.Copy(io.Discard, io.LimitReader(r.Body, 2<<20))
				kind := "image/"
				if i == 0 {
					kind = "text/html"
				}
				if e == nil && n > 1000 && r.StatusCode == 200 && strings.HasPrefix(r.Header.Get("Content-Type"), kind) {
					return "ok"
				}
				return fmt.Sprintf("%d-%d", r.StatusCode, n)
			}
			v := probe("tcp")
			if v != "ok" {
				v += "/v4-" + probe("tcp4")
			}
			if strings.Contains(family, "6") {
				v += "/6-" + probe("tcp6")
			}
			c <- result{i, family + "-" + v}
		}()
	}
	values := make([]string, len(targets)+3)
	for range values {
		r := <-c
		values[r.i] = r.value
	}
	fmt.Printf("youtube=%s images=%s discordDNS=%s h3=%s/%s shared=%s\n", values[0], strings.Join(values[1:4], ","), values[4], values[5], values[6], values[7])
}

const (
	googleSTUN     = "stun.l.google.com:19302"
	cloudflareSTUN = "stun.cloudflare.com:3478"
)

func sharedSTUN() string {
	return stunSeries("", googleSTUN, cloudflareSTUN, googleSTUN)
}

func stunSeries(exit string, peers ...string) string {
	u, e := net.ListenUDP("udp4", nil)
	if e != nil {
		return "bind"
	}
	defer u.Close()
	results := ""
	for _, name := range peers {
		a, e := net.ResolveUDPAddr("udp4", name)
		if e != nil {
			results += "D"
			continue
		}
		req := make([]byte, 20)
		binary.BigEndian.PutUint16(req, 1)
		binary.BigEndian.PutUint32(req[4:], 0x2112a442)
		rand.Read(req[8:])
		buf := make([]byte, 1500)
		if u.SetDeadline(time.Now().Add(2200*time.Millisecond)) != nil {
			return "deadline"
		}
		if n, err := u.WriteToUDP(req, a); err != nil || n != len(req) {
			results += "E"
			continue
		}
		n, src, e := u.ReadFromUDP(buf)
		if os.IsTimeout(e) {
			results += "X"
		} else if e != nil {
			results += "R"
		} else if got := mapped(buf[:n], req); got == "" {
			results += "M"
		} else if src.String() != a.String() {
			results += "W"
		} else if exit != "" && got != exit {
			results += "P"
		} else {
			results += "Y"
		}
	}
	return results
}
