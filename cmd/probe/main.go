// probe is a lab echo client. It creates fresh flows and logs the local endpoints.
package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"
	"zakopw/internal/labweb"
)

func main() {
	if len(os.Args) == 3 && os.Args[1] == "hold-edits" {
		if err := holdEdits(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "web" && (os.Args[2] == "4" || os.Args[2] == "6") {
		c, e := labweb.Checker(5 * time.Second)
		if e == nil {
			t := labweb.Application(os.Args[2] == "6")
			r, err := c.Request(context.Background(), netip.Addr{}, t)
			if err == nil {
				fmt.Println(r.Local, t.IP, r.Host, r.Status)
				return
			}
			e = err
		}
		fmt.Println("ERROR", e)
		os.Exit(1)
	}
	if len(os.Args) == 3 && os.Args[1] == "survive" {
		if err := survive(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "probe serve|test|test-udp IP:PORT or probe dns4|dns6 NAME")
		os.Exit(2)
	}
	if os.Args[1] == "dns4" || os.Args[1] == "dns6" {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		r := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, network, "127.0.0.1:15353")
		}}
		start := time.Now()
		ips, err := r.LookupNetIP(ctx, "ip"+os.Args[1][3:], strings.TrimSuffix(os.Args[2], ".")+".")
		cancel()
		fmt.Fprintln(os.Stderr, "DNS elapsed", time.Since(start))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		for _, addr := range ips {
			fmt.Println(addr.Unmap())
		}
		return
	}
	dst, err := netip.ParseAddrPort(os.Args[2])
	if err != nil || !dst.IsValid() || dst.Port() == 0 || dst.Addr().IsUnspecified() || dst.Addr().IsMulticast() {
		fmt.Fprintln(os.Stderr, "use a specific address")
		os.Exit(2)
	}
	if os.Args[1] == "serve" {
		if !dst.Addr().IsPrivate() && !dst.Addr().IsLoopback() {
			fmt.Fprintln(os.Stderr, "only bind to private or loopback IPs")
			os.Exit(2)
		}
		if err = serve(dst.String()); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	modes := []string{"tcp", "udp", "sendto"}
	if os.Args[1] == "test-udp" {
		modes = modes[1:]
	} else if os.Args[1] == "test-reuse" {
		modes = modes[2:]
	} else if os.Args[1] != "test" {
		os.Exit(2)
	}
	failed := false
	for _, mode := range modes {
		start := time.Now()
		local, err := probe(mode, dst, os.Args[1] == "test-reuse")
		fmt.Printf("%s local=%s remote=%s elapsed=%v error=%v\n", mode, local, dst, time.Since(start), err)
		failed = failed || err != nil
	}
	if failed {
		os.Exit(1)
	}
}

const marker = "zakopw-probe/1"

func serve(address string) error {
	tcp, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp", address)
	if err != nil {
		return err
	}
	defer udp.Close()
	go func() {
		var b [128]byte
		for {
			n, from, e := udp.ReadFrom(b[:])
			if e != nil {
				return
			}
			if string(b[:n]) == marker {
				fmt.Println("udp from", from)
				udp.WriteTo(b[:n], from)
			}
		}
	}()
	for {
		c, e := tcp.Accept()
		if e != nil {
			return e
		}
		go func() {
			defer c.Close()
			c.SetDeadline(time.Now().Add(4 * time.Second))
			b := make([]byte, len(marker))
			if _, err := io.ReadFull(c, b); err == nil && string(b) == marker {
				fmt.Println("tcp from", c.RemoteAddr())
				c.Write(b)
			}
		}()
	}
}
func probe(mode string, dst netip.AddrPort, reuse bool) (string, error) {
	var c net.Conn
	var u *net.UDPConn
	var err error
	if mode == "sendto" {
		family := "udp4"
		if dst.Addr().Is6() {
			family = "udp6"
		}
		var bind *net.UDPAddr
		if reuse {
			bind = &net.UDPAddr{Port: 38291}
		}
		u, err = net.ListenUDP(family, bind)
		c = u
	} else {
		c, err = net.DialTimeout(mode, dst.String(), 3*time.Second)
	}
	if err != nil {
		return "", err
	}
	defer c.Close()
	local := c.LocalAddr().String()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	b := make([]byte, len(marker))
	if u != nil {
		_, err = u.WriteToUDPAddrPort([]byte(marker), dst)
		if err == nil {
			var from netip.AddrPort
			_, from, err = u.ReadFromUDPAddrPort(b)
			if err == nil && from != dst {
				err = fmt.Errorf("unexpected source %v", from)
			}
		}
	} else {
		_, err = c.Write([]byte(marker))
		if err == nil {
			_, err = io.ReadFull(c, b)
		}
	}
	if err == nil && !bytes.Equal(b, []byte(marker)) {
		err = fmt.Errorf("wrong payload")
	}
	return local, err
}
