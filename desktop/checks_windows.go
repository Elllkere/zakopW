package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"zakopw/internal/desk"
	"zakopw/internal/layout"
	"zakopw/internal/profiles"
)

type CheckResult struct {
	ID, Country string
	Millis      int64
	Members     []int64 // in catalog order: 0 untested, -1 failed, positive milliseconds
	Partial     bool
}
type probeState struct {
	mu   sync.Mutex
	stop context.CancelFunc
	core string
}

const (
	quickWorkers = 3
	fullWorkers  = 6
	probeTimeout = 10 * time.Second
)

func (a *App) CancelChecks() {
	p := &a.probes
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stop != nil {
		p.stop()
	}
}

// Each call is a bounded batch. Do not hold the session lock while probing.
func (a *App) CheckConnections(ids []string, mode string) ([]CheckResult, error) {
	return a.checkBatch(ids, mode, false)
}

// The single-row button requests the full breakdown even for a big group.
func (a *App) CheckConnection(id, mode string) ([]CheckResult, error) {
	return a.checkBatch([]string{id}, mode, true)
}

func (a *App) checkBatch(ids []string, mode string, full bool) ([]CheckResult, error) {
	p := &a.probes
	if len(ids) < 1 || len(ids) > 3 || (mode != "tcp" && mode != "https") {
		return nil, errors.New("invalid check")
	}
	core := p.core
	if mode == "https" && desk.ControlDisabled() {
		return nil, errors.New("proxy probes disabled")
	}
	if mode == "https" && core == "" {
		core = layout.DesktopCore()
		if core == "" {
			return nil, errors.New("Для проверки через прокси установите службу zakopW Network в настройках.")
		}
	}
	p.mu.Lock()
	if p.stop != nil || a.exiting.Load() {
		p.mu.Unlock()
		return nil, errors.New("check unavailable")
	}
	limit := probeTimeout
	if full {
		limit = (1 + (profiles.MaxMembers+fullWorkers-1)/fullWorkers) * probeTimeout
	}
	ctx, cancel := context.WithTimeout(a.ctx, limit)
	p.stop = cancel
	p.mu.Unlock()
	defer func() {
		cancel()
		p.mu.Lock()
		p.stop = nil
		p.mu.Unlock()
	}()
	servers, err := profiles.Lookup(desk.DB(a.root), ids)
	if err != nil {
		return nil, errors.New("Подключение не найдено. Обновите список.")
	}
	results := make([]CheckResult, len(ids))
	var wg sync.WaitGroup
	for i, s := range servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = measureCandidates(ctx, s, full, func(ctx context.Context, node profiles.Server) (int64, string) {
				if mode == "https" {
					return probeProxy(ctx, core, node)
				}
				if node.Scheme == "hysteria2" {
					return -1, ""
				}
				return measureTCP(ctx, net.JoinHostPort(node.Host, strconv.Itoa(int(node.Port)))), ""
			})
		}()
	}
	wg.Wait()
	return results, nil
}

// Quick tests stop at the first response. Individual checks run at most
// six probes concurrently and keep the original member order.
func measureCandidates(parent context.Context, s profiles.Server, full bool, probe func(context.Context, profiles.Server) (int64, string)) CheckResult {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	nodes := s.Candidates()
	r := CheckResult{ID: s.ID, Millis: -1}
	if s.Pool != nil {
		r.Members = make([]int64, len(nodes))
	}
	workers := quickWorkers
	attemptLimit := probeTimeout
	if full {
		workers = fullWorkers
	} else if deadline, ok := ctx.Deadline(); ok && len(nodes) > workers {
		// Reserve time for later exits even if every initial HTTPS probe stalls.
		// Limit the split so a large group still gets time for TLS handshakes.
		waves := min(4, (len(nodes)+workers-1)/workers)
		attemptLimit = min(attemptLimit, time.Until(deadline)/time.Duration(waves))
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	next := 0
	for range min(workers, len(nodes)) {
		wg.Go(func() {
			for {
				mu.Lock()
				if next >= len(nodes) || ctx.Err() != nil {
					mu.Unlock()
					return
				}
				i := next
				next++
				mu.Unlock()
				attempt, stop := context.WithTimeout(ctx, attemptLimit)
				ms, country := probe(attempt, nodes[i])
				incomplete := ms <= 0 && attemptLimit < probeTimeout && attempt.Err() != nil
				stop()
				mu.Lock()
				if ctx.Err() == nil && !incomplete {
					if ms <= 0 {
						ms = -1
					}
					if len(r.Members) > 0 {
						r.Members[i] = ms
					}
					if ms > 0 && (r.Millis < 0 || ms < r.Millis) {
						r.Millis, r.Country = ms, country
						if !full {
							cancel()
						}
					}
				}
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	for _, ms := range r.Members {
		if ms == 0 {
			r.Partial = true
			break
		}
	}
	return r
}

type traceBuffer struct{ data bytes.Buffer }

func (b *traceBuffer) Write(p []byte) (int, error) {
	if b.data.Len()+len(p) > 8192 {
		return 0, errors.New("oversized trace")
	}
	return b.data.Write(p)
}

// Return only the exit country. Never log the body or expose the IP to WebView.
func traceCountry(body []byte) (string, bool) {
	return traceCountryFor(body, "www.cloudflare.com")
}
func traceCountryFor(body []byte, host string) (string, bool) {
	fields := map[string]string{}
	for _, line := range strings.Split(string(body), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok {
			fields[k] = v
		}
	}
	if fields["h"] != host || fields["visit_scheme"] != "https" {
		return "", false
	}
	if _, err := netip.ParseAddr(fields["ip"]); err != nil {
		return "", false
	}
	code := fields["loc"]
	if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
		code = ""
	}
	return code, true
}

// The one-shot command uses only the requested outbound. No listener,
// fallback outbound, TUN, DNS rule or change to the active session.
func probeProxy(ctx context.Context, core string, s profiles.Server) (int64, string) {
	if desk.ControlDisabled() {
		return -1, ""
	}
	start := time.Now()
	s, ep, _, err := s.Pin(ctx)
	if err != nil {
		return -1, ""
	}
	out := s.DesktopOutbound(ep)
	if out == nil {
		return -1, ""
	}
	args := []string{"zakopw-trace"}
	config, err := json.Marshal(out)
	if err != nil {
		return -1, ""
	}
	defer clear(config)
	cmd := exec.CommandContext(ctx, core, args...)
	cmd.Dir = filepath.Dir(core)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	cmd.Stdin = bytes.NewReader(config)
	var trace traceBuffer
	cmd.Stdout = &trace
	err = cmd.Run()
	defer clear(trace.data.Bytes())
	if err != nil || ctx.Err() != nil {
		return -1, ""
	}
	code, ok := traceCountry(trace.data.Bytes())
	if !ok {
		return -1, ""
	}
	return max(int64(1), time.Since(start).Milliseconds()), code
}
