package main

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"zakopw/internal/profiles"
)

func TestQuickCheckSkipsStalledFirstWave(t *testing.T) {
	s := profiles.Server{Pool: &profiles.Pool{Members: make([]profiles.Server, 100)}}
	s.Pool.Members[3].Port = 443
	ctx, stop := context.WithTimeout(t.Context(), 600*time.Millisecond)
	defer stop()
	result := measureCandidates(ctx, s, false, func(attempt context.Context, m profiles.Server) (int64, string) {
		if m.Port == 443 {
			return 31, "DE"
		}
		<-attempt.Done()
		return -1, ""
	})
	if result.Millis != 31 || result.Country != "DE" || result.Members[3] != 31 || !result.Partial {
		t.Fatal("first three stalled exits exhausted the group deadline")
	}
	for _, ms := range result.Members[:3] {
		if ms != 0 {
			t.Fatal("shortened probe was reported as a confirmed failure")
		}
	}
}

func TestCandidateChecks(t *testing.T) {
	s := profiles.Server{ID: "pool", Pool: &profiles.Pool{Members: make([]profiles.Server, 100)}}
	for i := range s.Pool.Members {
		s.Pool.Members[i].Port = uint16(i + 1)
	}
	ctx, stop := context.WithTimeout(t.Context(), 2*time.Second)
	defer stop()
	var calls, active, peak atomic.Int32
	r := measureCandidates(ctx, s, false, func(ctx context.Context, m profiles.Server) (int64, string) {
		calls.Add(1)
		switch m.Port {
		case 2:
			return -1, ""
		case 4:
			return 45, "NL"
		default:
			<-ctx.Done()
			return -1, ""
		}
	})
	if r.Millis != 45 || r.Country != "NL" || !r.Partial || r.Members[3] != 45 || calls.Load() > 4 {
		t.Fatal("quick check missed a working exit")
	}
	calls.Store(0)
	r = measureCandidates(ctx, s, true, func(ctx context.Context, m profiles.Server) (int64, string) {
		calls.Add(1)
		n := active.Add(1)
		defer active.Add(-1)
		for old := peak.Load(); n > old; old = peak.Load() {
			if peak.CompareAndSwap(old, n) {
				break
			}
		}
		time.Sleep(time.Millisecond)
		if m.Port == 2 {
			return -1, ""
		}
		if m.Port == 100 {
			return 10, "DE"
		}
		return 45, "NL"
	})
	if r.Partial || r.Millis != 10 || r.Country != "DE" || r.Members[99] != 10 || r.Members[1] != -1 || calls.Load() != 100 || peak.Load() > 6 || peak.Load() < 2 {
		t.Fatal("incomplete or unbounded individual check")
	}
	r = measureCandidates(ctx, s, false, func(context.Context, profiles.Server) (int64, string) { return -1, "" })
	if r.Partial || r.Millis != -1 {
		t.Fatal("all members failed")
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	r = measureCandidates(cancelCtx, s, false, func(context.Context, profiles.Server) (int64, string) { cancel(); return -1, "" })
	if !r.Partial || r.Millis != -1 {
		t.Fatal("incomplete probe reported a failed group")
	}
}
