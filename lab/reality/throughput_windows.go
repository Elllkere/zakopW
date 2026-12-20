package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// Fixed-size HTTPS GET. No redirects, compression, cookies or response logging.
// Time includes DNS and a fresh TLS connection, but not process creation.
func downloadTrial() {
	const size = 4 << 20
	for range 3 {
		tr := transport()
		tr.DisableCompression = true
		local := make(chan bool, 1)
		tr.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
			c, e := (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
			if e == nil {
				select {
				case local <- c.LocalAddr().(*net.TCPAddr).IP.String() == tun:
				default:
				}
			}
			return c, e
		}
		start := time.Now()
		res, e := client(tr, 12*time.Second).Get("https://speed.cloudflare.com/__down?bytes=4194304")
		if e != nil {
			fmt.Println("download=false")
			return
		}
		n, e := io.Copy(io.Discard, io.LimitReader(res.Body, size+1))
		res.Body.Close()
		ms := time.Since(start).Milliseconds()
		if e != nil || n != size || res.StatusCode != http.StatusOK || res.TLS == nil || len(local) != 1 || !<-local {
			fmt.Println("download=false")
			return
		}
		fmt.Printf("fourMiBms=%d\n", ms)
	}
}
