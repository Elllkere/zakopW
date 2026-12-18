package main

import (
	"bytes"
	"context"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	dns "golang.org/x/net/dns/dnsmessage"
	"io"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestPrivateLAN(t *testing.T) {
	a, b := net.Pipe()
	checkLAN(t, a, b)
}

func TestQEMUHub(t *testing.T) {
	exe := os.Getenv("QEMU")
	if exe == "" {
		t.Skip("set QEMU to qemu-system-x86_64.exe")
	}
	listen := func() *net.TCPListener {
		l, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if e != nil {
			t.Fatal(e)
		}
		l.SetDeadline(time.Now().Add(10 * time.Second))
		t.Cleanup(func() { l.Close() })
		return l
	}
	a, b := listen(), listen()
	cmd := exec.Command(exe, "-display", "none", "-machine", "q35", "-m", "256", "-nodefaults",
		"-netdev", "socket,id=peer,connect="+a.Addr().String(), "-netdev", "socket,id=client,connect="+b.Addr().String(),
		"-netdev", "hubport,id=peerPort,hubid=0,netdev=peer",
		"-netdev", "hubport,id=guestPort,hubid=0,netdev=client")
	cmd.Stderr = os.Stderr
	if e := cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	c, e := a.Accept()
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	d, e := b.Accept()
	if e != nil {
		t.Fatal(e)
	}
	checkLAN(t, d, c)
}

func checkLAN(t *testing.T, a, b net.Conn) {
	server, port := fixture()
	defer server.Close()
	guest, nic := network("\x52\x54\x00\x77\x00\x10", []string{"10.77.0.10", "fd77::10"})
	defer guest.Close()
	defer a.Close()
	defer b.Close()
	go wire(a, nic)
	go wire(b, port)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	send := func(c net.Conn, b []byte) {
		t.Helper()
		if _, e := c.Write(b); e != nil {
			t.Fatal(e)
		}
	}
	receive := func(c net.Conn, want []byte) {
		t.Helper()
		r := make([]byte, len(want))
		_, e := io.ReadFull(c, r)
		if e != nil || !bytes.Equal(r, want) {
			t.Fatalf("received %x want %x error %v", r, want, e)
		}
	}
	open := func(ip string, p uint16, stream bool) net.Conn {
		t.Helper()
		a, n := addr(ip, p)
		var c net.Conn
		var e error
		if stream {
			c, e = gonet.DialTCPWithBind(ctx, guest, tcpip.FullAddress{}, a, n)
		} else {
			c, e = gonet.DialUDP(guest, nil, &a, n)
		}
		if e != nil {
			t.Fatal(e)
		}
		c.SetDeadline(time.Now().Add(3 * time.Second))
		return c
	}
	for _, ip := range endpoints {
		for _, tcp := range []bool{true, false} {
			c := open(ip, 39091, tcp)
			send(c, []byte(marker))
			receive(c, []byte(marker))
			c.Close()
		}
	}
	c := open("10.77.0.53", 53, false)
	m := dns.Message{Questions: []dns.Question{{Name: dns.MustNewName("plain.example.test."), Type: dns.TypeA, Class: dns.ClassINET}}}
	q, _ := m.Pack()
	send(c, q)
	var r [512]byte
	n, e := c.Read(r[:])
	c.Close()
	if e != nil || m.Unpack(r[:n]) != nil || len(m.Answers) != 1 || m.Answers[0].Body.(*dns.AResource).A != [4]byte{10, 77, 0, 20} {
		t.Fatal(e, m)
	}
	for _, cmd := range []byte{1, 3} {
		s := open("10.77.0.2", 1080, true)
		send(s, []byte{5, 1, 0})
		receive(s, []byte{5, 0})
		dst := []byte{1, 10, 77, 0, 20, 152, 179}
		send(s, append([]byte{5, cmd, 0}, dst...))
		receive(s, []byte{5, 0, 0, 1, 10, 77, 0, 2, 4, 56})
		if cmd == 1 {
			send(s, []byte(marker))
			receive(s, []byte(marker))
		} else {
			u := open("10.77.0.2", 1080, false)
			packet := append(append([]byte{0, 0, 0}, dst...), marker...)
			send(u, packet)
			receive(u, packet)
			u.Close()
		}
		s.Close()
	}
}
