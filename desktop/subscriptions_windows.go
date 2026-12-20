package main

import (
	"context"
	"time"

	"zakopw/internal/desk"
	"zakopw/internal/profiles"
)

func (a *App) cancelScheduled() {
	if a.cancelRefresh != nil {
		a.cancelRefresh()
	}
	a.nextCheck = time.Time{}
}

func (a *App) canRefresh(startup bool) bool {
	if a.manualRefresh || a.exiting.Load() || a.wanted.Load() != startup || (startup && !a.beforeConnect) {
		return false
	}
	state, err := desk.Send("status")
	return err == nil && state == "disconnected"
}

func dueSources(entries []profiles.Entry, now time.Time) []string {
	seen := map[string]bool{}
	var names []string
	for _, e := range entries {
		if !e.Subscription || !e.Schedule.Due(now) {
			continue
		}
		if e.Selected {
			names = append([]string{e.Source}, names...)
			seen[e.Source] = true
		}
	}
	for _, e := range entries {
		if !seen[e.Source] && e.Subscription && e.Schedule.Due(now) {
			names = append(names, e.Source)
			seen[e.Source] = true
		}
	}
	return names
}

// Called by the monitor with mu held. Manual commands take priority while
// HTTPS is in progress. Never apply a result after the session changes.
func (a *App) refreshDueLocked(parent context.Context, startup bool) {
	entries, err := a.entries()
	if err != nil {
		return
	}
	now := time.Now()
	if a.scheduleClock != nil {
		now = a.scheduleClock()
	}
	names := dueSources(entries, now)
	if len(names) == 0 || !a.canRefresh(startup) || networkPath() == "" {
		return
	}
	budget := 45 * time.Second
	if startup {
		budget = 6 * time.Second
	}
	ctx, cancel := context.WithTimeout(parent, budget)
	a.cancelRefresh = cancel
	defer func() { cancel(); a.cancelRefresh = nil }()
	for _, name := range names {
		if ctx.Err() != nil || !a.canRefresh(startup) {
			return
		}
		a.mu.Unlock()
		commit := a.formats.PrepareRefresh(ctx, desk.DB(a.root), name, now)
		a.mu.Lock()
		if ctx.Err() == context.Canceled || !a.canRefresh(startup) {
			return
		}
		_ = commit()
		a.revision.Add(1)
	}
}
