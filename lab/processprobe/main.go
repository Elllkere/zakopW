// Two byte-identical copies with different paths exercise one ALE AppID rule.
package main

import (
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"time"
)

func dns(connected bool) error {
	peer := &net.UDPAddr{IP: net.IPv4(10, 0, 2, 3), Port: 53}
	var c *net.UDPConn
	var err error
	if connected {
		c, err = net.DialUDP("udp4", nil, peer)
	} else {
		c, err = net.ListenUDP("udp4", nil)
	}
	if err != nil {
		return err
	}
	defer c.Close()
	fmt.Printf("udp connected=%v local=%s peer=%s ", connected, c.LocalAddr(), peer)
	c.SetDeadline(time.Now().Add(4 * time.Second))
	q := []byte("\x31\x42\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07discord\x03com\x00\x00\x01\x00\x01")
	if connected {
		_, err = c.Write(q)
	} else {
		_, err = c.WriteToUDP(q, peer)
	}
	if err != nil {
		return err
	}
	var buf [1536]byte
	n, src, err := c.ReadFromUDP(buf[:])
	if err != nil {
		return err
	}
	if src.String() != peer.String() || n < 12 || buf[0] != q[0] || buf[1] != q[1] || buf[2]&0x80 == 0 || buf[3]&15 != 0 || buf[6] == 0 && buf[7] == 0 {
		return fmt.Errorf("invalid answer")
	}
	return nil
}
func https(ip string) error {
	addr := net.JoinHostPort(ip, "443")
	c, err := net.DialTimeout("tcp4", addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	fmt.Printf("tcp local=%s peer=%s ", c.LocalAddr(), addr)
	c.SetDeadline(time.Now().Add(6 * time.Second))
	t := tls.Client(c, &tls.Config{ServerName: "discord.com", MinVersion: tls.VersionTLS12})
	return t.Handshake()
}
func main() {
	if len(os.Args) != 2 || net.ParseIP(os.Args[1]).To4() == nil {
		os.Exit(2)
	}
	fmt.Println("TLS", https(os.Args[1]))
	fmt.Println("DNS", dns(true))
	fmt.Println("DNS", dns(false))
}
