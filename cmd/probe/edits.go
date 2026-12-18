package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Each worker holds six independent sockets for the entire edit sequence.
// A fresh control socket is never used to repair an existing connection.
type editSocket struct {
	net.Conn
	dst netip.AddrPort
	tag string
}

func openEdit(tag string, dst netip.AddrPort) (*editSocket, error) {
	family := tag[1:2]
	var conn net.Conn
	var e error
	if tag[2] == 's' {
		conn, e = net.ListenUDP("udp"+family, nil)
	} else {
		proto := "tcp"
		if tag[2] == 'u' {
			proto = "udp"
		}
		conn, e = net.DialTimeout(proto+family, dst.String(), 3*time.Second)
	}
	if e != nil {
		return nil, e
	}
	return &editSocket{conn, dst, tag}, nil
}

func editError(e error) string {
	var n syscall.Errno
	switch {
	case e == nil:
		return "ok"
	case errors.Is(e, os.ErrDeadlineExceeded):
		return "timeout"
	case errors.Is(e, io.EOF):
		return "eof"
	case errors.As(e, &n):
		return fmt.Sprintf("os%d", uintptr(n))
	default:
		return "error"
	}
}

func (s *editSocket) send(phase byte, seq int, limit time.Duration) string {
	token := fmt.Sprintf("zw%s%c%08d", s.tag, phase, seq)
	if len(token) != len(marker) {
		return "format"
	}
	if e := s.SetDeadline(time.Now().Add(limit)); e != nil {
		return editError(e)
	}
	var e error
	if s.tag[2] == 's' {
		_, e = s.Conn.(*net.UDPConn).WriteToUDPAddrPort([]byte(token), s.dst)
	} else {
		_, e = s.Write([]byte(token))
	}
	if e != nil {
		return editError(e)
	}
	reply := make([]byte, len(token))
	for {
		var n int
		if s.tag[2] == 's' {
			var from netip.AddrPort
			n, from, e = s.Conn.(*net.UDPConn).ReadFromUDPAddrPort(reply)
			if e == nil && from != s.dst {
				return "source"
			}
		} else if s.tag[2] == 'u' {
			n, e = s.Read(reply)
		} else {
			n, e = io.ReadFull(s.Conn, reply)
		}
		if e != nil {
			return editError(e)
		}
		if n != len(reply) {
			return "short"
		}
		if string(reply) == token {
			return "ok"
		}
		// A late reply cannot confirm a later probe.
		if string(reply[:5]) != token[:5] {
			return "wrong"
		}
	}
}

func stageFile(stage int) string { return fmt.Sprintf("hold-%d.flag", stage) }
func editDestination(tag string, stage int) (netip.AddrPort, error) {
	raw, e := os.ReadFile(stageFile(stage))
	if e != nil {
		return netip.AddrPort{}, e
	}
	fields := strings.Fields(string(raw))
	if len(fields) != 4 {
		return netip.AddrPort{}, fmt.Errorf("missing DNS samples")
	}
	suffix := map[byte]string{'p': "22", 'q': "22", 'i': "20", 'j': "21", 'c': "23", 'k': "23"}[tag[0]]
	addr := "203.0.113." + suffix
	idx := 0
	if tag[1] == '6' {
		addr = "2001:db8:77::" + suffix
		idx = 1
	}
	if tag[0] == 'e' {
		idx += 2
	}
	if suffix == "" {
		addr = fields[idx]
	}
	ip, err := netip.ParseAddr(addr)
	if err != nil || ip.Is6() != (tag[1] == '6') {
		return netip.AddrPort{}, fmt.Errorf("bad address %s", addr)
	}
	return netip.AddrPortFrom(ip, 39091), nil
}

func runEdits(tag string) error {
	dst, e := editDestination(tag, 0)
	if e != nil {
		return e
	}
	s, e := openEdit(tag, dst)
	if e != nil {
		return e
	}
	defer s.Close()
	for stage := 0; stage <= 6; stage++ {
		if stage != 0 {
			end := time.Now().Add(35 * time.Second)
			sent, ok := 0, 0
			for {
				if _, e = os.Stat(stageFile(stage)); e == nil {
					break
				}
				if time.Now().After(end) {
					return fmt.Errorf("no stage %d", stage)
				}
				sent++
				if s.send('h'+byte(stage), sent, 500*time.Millisecond) == "ok" {
					ok++
				}
				time.Sleep(220 * time.Millisecond)
			}
			fmt.Printf("MID %d %s %d %d\n", stage, tag, sent, ok)
		}
		var results []string
		for i := 1; i <= 3; i++ {
			if i > 1 {
				time.Sleep(120 * time.Millisecond)
			}
			results = append(results, s.send('a'+byte(stage), i, 650*time.Millisecond))
		}
		fmt.Printf("HELD %d %s %s %s %s\n", stage, tag, s.LocalAddr(), s.dst, strings.Join(results, ","))
		if stage > 0 && strings.Contains([]string{"", "pq", "ij", "de", "de", "ij", "pq"}[stage], tag[:1]) {
			next, e := editDestination(tag, stage)
			if e != nil {
				return e
			}
			fresh, e := openEdit(tag, next)
			if e != nil {
				return e
			}
			status := fresh.send('A'+byte(stage), 1, 2*time.Second)
			fmt.Printf("FRESH %d %s %s %s %s\n", stage, tag, fresh.LocalAddr(), next, status)
			fresh.Close()
		}
		fmt.Printf("DONE %d %s\n", stage, tag)
	}
	if tag[2] != 't' && strings.Contains("pqijd", tag[:1]) {
		// Rebind the exact same port and peer after the cleanup tick.
		port := s.LocalAddr().(*net.UDPAddr).Port
		if e = s.Close(); e != nil {
			return e
		}
		time.Sleep(900 * time.Millisecond)
		local := &net.UDPAddr{Port: port}
		var conn *net.UDPConn
		if tag[2] == 's' {
			conn, e = net.ListenUDP("udp"+tag[1:2], local)
		} else {
			conn, e = net.DialUDP("udp"+tag[1:2], local, net.UDPAddrFromAddrPort(dst))
		}
		if e != nil {
			return fmt.Errorf("rebind %s: %w", tag, e)
		}
		defer conn.Close()
		rebound := editSocket{conn, dst, tag}
		status := rebound.send('R', 1, 1500*time.Millisecond)
		fmt.Printf("REBOUND 6 %s %s %s %s\n", tag, conn.LocalAddr(), dst, status)
		if status != "ok" {
			return fmt.Errorf("rebind %s: %s", tag, status)
		}
	}
	return nil
}

func holdEdits(role string) error {
	if os.Getenv("COMPUTERNAME") != "ZAKOPW-LAB" || len(role) != 1 || !strings.Contains("pqijdeck", role) {
		return fmt.Errorf("guest only")
	}
	if _, err := os.Stat("guest.marker"); err != nil {
		return err
	}
	var wg sync.WaitGroup
	errs := make(chan error, 6)
	for _, family := range []string{"4", "6"} {
		for _, proto := range []string{"t", "u", "s"} {
			wg.Add(1)
			go func() { defer wg.Done(); errs <- runEdits(role + family + proto) }()
		}
	}
	wg.Wait()
	close(errs)
	var result error
	for e := range errs {
		result = errors.Join(result, e)
	}
	if result == nil {
		fmt.Println("FINISHED", role)
	}
	return result
}
