package main

import (
	"testing"
	"time"
	"zakopw/internal/policy"
)

func TestTrafficIsolation(t *testing.T) {
	now := time.Now()
	m := meterFor(policy.Plan{Config: policy.Config{Rules: []policy.Rule{{Action: "direct"}}}})
	a := coreFlow{ID: "first", Chains: []string{"upstream"}, Download: 16000}
	a.Metadata.Type = "tun/capture"
	b := a
	b.ID = "closed"
	b.Upload = 3000000
	if m.sample(&coreStats{Connections: []coreFlow{a, b}}, now) != (bytePair{}) {
		t.Fatal("pre-existing traffic")
	}
	a.Download += 400
	b.ID = "new"
	b.Upload = 80
	b.Download = 10
	direct := b
	direct.ID = "direct"
	direct.Chains = []string{"bypass"}
	direct.Download = 100000
	dns := a
	dns.ID = "dns"
	dns.Metadata.Type = "direct/lab-dns"
	s := &coreStats{DownloadTotal: 900000, UploadTotal: 600000, Connections: []coreFlow{a, b, direct, dns}}
	if d := m.sample(s, now.Add(time.Second*2)); d != (bytePair{205, 40}) {
		t.Fatal(d)
	}
	m = meterFor(policy.Plan{})
	if m.sample(s, now) != (bytePair{}) {
		t.Fatal("session reset")
	}
	s.DownloadTotal += 111
	if d := m.sample(s, now.Add(time.Second)); d != (bytePair{111, 0}) {
		t.Fatal(d)
	}
}
