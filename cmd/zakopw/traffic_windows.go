package main

import (
	"slices"
	"time"

	"zakopw/internal/policy"
)

type bytePair struct{ down, up uint64 }
type trafficMeter struct {
	last     time.Time
	totals   bytePair
	filtered bool
	prev     map[string]bytePair
}

func meterFor(p policy.Plan) trafficMeter {
	for _, r := range p.Rules {
		if r.Action == "direct" {
			return trafficMeter{filtered: true}
		}
	}
	return trafficMeter{}
}

// A proxy-only core counts completed transfers as well. If a bypass exists,
// only take deltas on TUN flows whose outbound chain includes upstream.
// Never subtract sums of live sockets: a closing socket would hide traffic
// on unrelated connections. Do not retain destinations or process metadata.
func (m *trafficMeter) sample(s *coreStats, now time.Time) bytePair {
	var d bytePair
	elapsed := now.Sub(m.last).Seconds()
	first := m.last.IsZero()
	if !m.filtered {
		if s.DownloadTotal >= m.totals.down && s.UploadTotal >= m.totals.up {
			d = bytePair{s.DownloadTotal - m.totals.down, s.UploadTotal - m.totals.up}
		}
		m.totals = bytePair{s.DownloadTotal, s.UploadTotal}
	} else {
		next := make(map[string]bytePair)
		for _, c := range s.Connections {
			if c.Metadata.Type != "tun/capture" || c.ID == "" || !slices.Contains(c.Chains, "upstream") {
				continue
			}
			old := m.prev[c.ID]
			if c.Download >= old.down && c.Upload >= old.up {
				d.down += c.Download - old.down
				d.up += c.Upload - old.up
			}
			next[c.ID] = bytePair{c.Download, c.Upload}
		}
		m.prev = next
	}
	m.last = now
	if first || elapsed <= 0 || elapsed > 5 {
		return bytePair{}
	}
	return bytePair{uint64(float64(d.down) / elapsed), uint64(float64(d.up) / elapsed)}
}
