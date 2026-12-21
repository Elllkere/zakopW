package main

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"zakopw/internal/desk"
	"zakopw/internal/layout"
)

// Only UI metadata is cached. InstallUpdate always fetches a fresh asset.
type releaseRecord struct {
	Installed string
	Checked   int64
	Info      ReleaseInfo
}

func (r releaseRecord) valid() bool {
	if r.Installed != appVersion || r.Checked <= 0 {
		return false
	}
	switch r.Info.Status {
	case "current":
		return r.Info.Version == appVersion
	case "empty", "invalid":
		return r.Info.Version == ""
	case "failed", "available":
		if r.Info.Version == "" {
			return r.Info.Status == "failed"
		}
		current, ok := versionNumber(appVersion)
		next, valid := versionNumber(r.Info.Version)
		return ok && valid && next > current
	}
	return false
}

type releaseSchedule struct {
	mu       sync.Mutex // independent of connection and subscription operations
	loaded   bool
	last     releaseRecord
	finished time.Time
}

func (s *releaseSchedule) check(ctx context.Context, root string, client *http.Client, now time.Time, force bool) (ReleaseInfo, bool) {
	started := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	path := filepath.Join(root, "release-check.json")
	if !s.loaded {
		s.loaded = true
		var saved releaseRecord
		if raw, err := os.ReadFile(path); err == nil && json.Unmarshal(raw, &saved) == nil && saved.valid() {
			s.last = saved
		}
	}
	previous := s.last.Info
	interval := 24 * time.Hour
	if previous.Status == "failed" || previous.Status == "invalid" {
		interval = time.Hour
	}
	age := now.Sub(time.Unix(s.last.Checked, 0))
	if started.Before(s.finished) || (!force && s.last.Checked > 0 && age >= 0 && age < interval) {
		return previous, false
	}
	info, _ := latestRelease(ctx, client)
	if ctx.Err() != nil {
		return previous, false
	}
	if info.Status == "failed" && (previous.Status == "available" || previous.Status == "failed") {
		// Keep the last known update visible during a temporary outage.
		info.Version = previous.Version
	}
	s.finished = time.Now()
	s.last = releaseRecord{Installed: appVersion, Checked: now.Unix(), Info: info}
	if raw, err := json.Marshal(s.last); err == nil {
		_ = os.WriteFile(path, raw, 0600)
	}
	return info, true
}

func (a *App) checkRelease(ctx context.Context, force bool) (ReleaseInfo, bool) {
	if desk.ControlDisabled() || !layout.Portable || a.exiting.Load() || a.updating.Load() {
		return ReleaseInfo{Status: "unavailable"}, false
	}
	return a.releases.check(ctx, a.root, &http.Client{CheckRedirect: releaseRedirect}, time.Now(), force)
}

func (a *App) CheckUpdate(force bool) ReleaseInfo {
	info, _ := a.checkRelease(a.ctx, force)
	return info
}

func (a *App) monitorReleases(ctx context.Context) {
	// Check the wall clock after sleep as well as while hidden in the tray.
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if info, checked := a.checkRelease(ctx, false); checked && ctx.Err() == nil && !a.exiting.Load() {
				runtime.EventsEmit(a.ctx, "release-checked", info)
			}
		}
	}
}
