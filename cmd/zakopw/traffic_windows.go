package main

import "time"

type coreFlow struct {
	serial           uint64
	Upload, Download uint64
	Chains           []string
	Metadata         struct{ Type, Network, SourcePort, DestinationPort string }
}
type coreStats struct {
	Connections                []coreFlow
	DownloadTotal, UploadTotal uint64
}

type bytePair struct{ down, up uint64 }
type trafficMeter struct {
	last   time.Time
	totals bytePair
}

// Xray counts only capture → upstream, including completed transfers.
func (m *trafficMeter) sample(s *coreStats, now time.Time) bytePair {
	var d bytePair
	elapsed := now.Sub(m.last).Seconds()
	first := m.last.IsZero()

	if s.DownloadTotal >= m.totals.down && s.UploadTotal >= m.totals.up {
		d = bytePair{s.DownloadTotal - m.totals.down, s.UploadTotal - m.totals.up}
	}
	m.totals = bytePair{s.DownloadTotal, s.UploadTotal}
	m.last = now
	if first || elapsed <= 0 || elapsed > 5 {
		return bytePair{}
	}
	return bytePair{uint64(float64(d.down) / elapsed), uint64(float64(d.up) / elapsed)}
}
