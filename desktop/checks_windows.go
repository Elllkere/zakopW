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
}
type probeState struct {
	mu   sync.Mutex
	stop context.CancelFunc
	core string
}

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
	p := &a.probes
	if len(ids) < 1 || len(ids) > 3 || (mode != "tcp" && mode != "https") {
		return nil, errors.New("invalid check")
	}
	core := p.core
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
	ctx, cancel := context.WithTimeout(a.ctx, 10*time.Second)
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
			r := CheckResult{ID: s.ID, Millis: -1}
			if mode == "https" {
				r.Millis, r.Country = probeProxy(ctx, core, s)
			} else if s.Scheme != "hysteria2" {
				r.Millis = measureTCP(ctx, net.JoinHostPort(s.Host, strconv.Itoa(int(s.Port))))
			}
			results[i] = r
		}()
	}
	wg.Wait()
	return results, nil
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
	start := time.Now()
	ep, err := s.Endpoint(ctx)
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
