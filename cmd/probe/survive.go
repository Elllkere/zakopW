package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// Two copies of the lab binary with distinct ALE_APP_IDs. Each keeps four
// sockets across the outage. Only after measuring survival do we attempt
// a distinct application-level reconnect for TCP sockets that closed.
type heldSocket struct {
	net.Conn
	tag string
}

func (s heldSocket) exchange(phase byte, seq int, limit time.Duration) error {
	token := []byte(fmt.Sprintf("zw%s%c%08d", s.tag, phase, seq))
	if len(token) != len(marker) {
		return fmt.Errorf("invalid tag")
	}
	if e := s.SetDeadline(time.Now().Add(limit)); e != nil {
		return e
	}
	if _, e := s.Write(token); e != nil {
		return e
	}
	reply := make([]byte, len(token))
	for {
		if _, e := io.ReadFull(s.Conn, reply); e != nil {
			return e
		}
		if bytes.Equal(reply, token) {
			return nil
		}
		if s.tag[2] != 'u' {
			return fmt.Errorf("bad TCP echo")
		}
	}
}

func (s heldSocket) watch(start time.Time) error {
	if s.tag[2] == 't' {
		// Exactly one outstanding write. TCP, not the probe, performs retransmits.
		e := s.exchange('x', 1, 55*time.Second)
		if e != nil {
			return e
		}
	} else {
		missed := 0
		for i := 1; ; i++ {
			if time.Since(start) > 50*time.Second {
				return fmt.Errorf("UDP did not recover")
			}
			if e := s.exchange('x', i, 400*time.Millisecond); e == nil {
				break
			}
			missed++
			time.Sleep(100 * time.Millisecond)
		}
		if missed < 3 {
			return fmt.Errorf("no sustained UDP loss")
		}
		fmt.Printf("MISSED %s %d\n", s.tag, missed)
	}
	ms := time.Since(start).Milliseconds()
	if ms < 24000 {
		return fmt.Errorf("unexpected early echo %dms", ms)
	}
	if e := s.exchange('r', 2, 5*time.Second); e != nil {
		return e
	}
	fmt.Printf("RESUMED %s %s %s %d\n", s.tag, s.LocalAddr(), s.RemoteAddr(), ms)
	return nil
}

func survive(role string) error {
	if os.Getenv("COMPUTERNAME") != "ZAKOPW-LAB" || (role != "selected" && role != "direct") {
		return fmt.Errorf("guest probe only")
	}
	if _, err := os.Stat("guest.marker"); err != nil {
		return err
	}
	var sockets []heldSocket
	for _, dst := range []string{"203.0.113.21:39091", "[2001:db8:77::21]:39091"} {
		family := "4"
		if dst[0] == '[' {
			family = "6"
		}
		for _, proto := range []string{"tcp", "udp"} {
			c, e := net.DialTimeout(proto+family, dst, 4*time.Second)
			if e != nil {
				return e
			}
			defer c.Close()
			s := heldSocket{c, role[:1] + family + proto[:1]}
			if e = s.exchange('b', 0, 4*time.Second); e != nil {
				return e
			}
			fmt.Printf("OPEN %s %s %s\n", s.tag, s.LocalAddr(), s.RemoteAddr())
			sockets = append(sockets, s)
		}
	}
	fmt.Println("READY")
	until := time.Now().Add(20 * time.Second)
	for {
		if _, err := os.Stat("cut.flag"); err == nil {
			break
		}
		if time.Now().After(until) {
			return fmt.Errorf("outage not started")
		}
		time.Sleep(10 * time.Millisecond)
	}
	start := time.Now()
	var wg sync.WaitGroup
	errs := make([]error, len(sockets))
	for i, s := range sockets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.watch(start); err != nil {
				fmt.Printf("LOST %s %d %v\n", s.tag, time.Since(start).Milliseconds(), err)
				errs[i] = err
			}
		}()
	}
	wg.Wait()
	for i, e := range errs {
		if e == nil {
			continue
		}
		old := sockets[i]
		if old.tag[2] != 't' {
			return e
		}
		// Only a client can open a replacement TCP stream. Never replay
		// unacknowledged application data from the old connection.
		addr := old.RemoteAddr().String()
		old.Close()
		for attempt := 1; attempt <= 4; attempt++ {
			var conn net.Conn
			conn, e = net.DialTimeout("tcp"+old.tag[1:2], addr, 3*time.Second)
			if e == nil {
				next := heldSocket{conn, old.tag}
				e = next.exchange('n', attempt, 3*time.Second)
				conn.Close()
				if e == nil {
					fmt.Printf("REDIALED %s %s %s %d %d\n", old.tag, conn.LocalAddr(), addr, time.Since(start).Milliseconds(), attempt)
					break
				}
			}
			time.Sleep(500 * time.Millisecond)
		}
		if e != nil {
			return e
		}
	}
	return nil
}
