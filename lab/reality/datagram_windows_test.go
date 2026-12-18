package main

import "testing"

func TestSTUNReply(t *testing.T) {
	req := make([]byte, 20)
	copy(req[4:], []byte{0x21, 0x12, 0xa4, 0x42, 1})
	b := append([]byte(nil), req...)
	b[0] = 1
	b[1] = 1
	b[3] = 12
	b = append(b, 0, 32, 0, 8, 0, 1, 1, 2, 0x21^8, 0x12^8, 0xa4^4, 0x42^4)
	if mapped(b, req) != "8.8.4.4" {
		t.Fatal("mapped address")
	}
	for i := range b {
		if mapped(b[:i], req) != "" {
			t.Fatal("truncation")
		}
	}
	b[8] ^= 1
	if mapped(b, req) != "" {
		t.Fatal("wrong transaction")
	}
	b[8] ^= 1
	b[22] = 255
	if mapped(b, req) != "" {
		t.Fatal("invalid attribute length")
	}
}
