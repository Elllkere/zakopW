package main

import (
	"net/netip"
	"testing"
	"zakopw/internal/policy"
)

func TestWFPFrames(t *testing.T) {
	p := policy.Plan{Config: policy.Config{Processes: []string{"C:\\Apps\\Два слова.exe", "D:\\a.exe"}}, Routes: policy.Prefixes{netip.MustParsePrefix("203.0.113.0/24")}}
	if wfpPacket(p) != "2 1\nC:\\Apps\\Два слова.exe\nD:\\a.exe\n203.0.113.0/24\n" {
		t.Fatal(wfpPacket(p))
	}
	if wfpPacket(policy.Plan{}) != "0 0\n" {
		t.Fatal("empty list")
	}
}
