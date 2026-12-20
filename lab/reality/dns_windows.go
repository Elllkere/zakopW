package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"net"
	"time"
)

// A timeout or SERVFAIL is not an empty positive response.
func emptyAAAA() bool {
	c, e := net.DialTimeout("udp4", "172.31.254.2:53", time.Second)
	if e != nil {
		return false
	}
	defer c.Close()
	req := []byte("\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03org\x00\x00\x1c\x00\x01")
	rand.Read(req[:2])
	c.SetDeadline(time.Now().Add(4 * time.Second))
	if _, e = c.Write(req); e != nil {
		return false
	}
	var buf [4096]byte
	n, e := c.Read(buf[:])
	return e == nil && n >= len(req) && bytes.Equal(buf[:2], req[:2]) && binary.BigEndian.Uint16(buf[2:])&0xfa0f == 0x8000 && bytes.Equal(buf[4:8], req[4:8]) && bytes.Equal(buf[12:len(req)], req[12:])
}
