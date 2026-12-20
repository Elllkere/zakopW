package main

import (
	"testing"
	"time"
)

func TestProxyTotalsWithBypass(t *testing.T) {
	var m trafficMeter
	now := time.Now()
	s := &coreStats{DownloadTotal: 100, UploadTotal: 200}
	if got := m.sample(s, now); got != (bytePair{}) {
		t.Fatal(got)
	}
	s.DownloadTotal += 8192
	s.UploadTotal += 2048
	if got := m.sample(s, now.Add(2*time.Second)); got != (bytePair{4096, 1024}) {
		t.Fatal(got)
	}
	s.DownloadTotal, s.UploadTotal = 1, 2
	if got := m.sample(s, now.Add(3*time.Second)); got != (bytePair{}) {
		t.Fatal(got)
	}
}
