package main

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/runtime"
	"zakopw/internal/desk"
	"zakopw/internal/layout"
	"zakopw/internal/routes"
)

func networkPath() string { return routes.Uplink().Key }

type recoveryPlan struct {
	path, candidate string
	wake            bool
	retry           time.Time
	delay           time.Duration
}

// Wait for two matching samples after a network transition. Losing a
// default route and then getting the same one back is also a transition.
func (p *recoveryPlan) next(now time.Time, state, path string) string {
	if path == "" {
		p.candidate = ""
		p.wake = true
		return ""
	}
	if path != p.candidate {
		p.candidate = path
		p.retry = time.Time{}
		p.delay = 0
		return ""
	}
	if state == desk.Offline || now.Before(p.retry) {
		return ""
	}
	if state == "disconnected" {
		return "connect"
	}
	if state == "connected" && (p.wake || p.path != path) {
		return "reload"
	}
	return ""
}
func (p *recoveryPlan) result(now time.Time, success bool) {
	if success {
		*p = recoveryPlan{path: p.candidate, candidate: p.candidate}
		return
	}
	p.delay = min(30*time.Second, max(2*time.Second, 2*p.delay))
	p.retry = now.Add(p.delay)
}

func (a *App) monitor(ctx context.Context) {
	ticker := time.NewTimer(0)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			waiting := a.WaitPhase() != ""
			event := a.monitorOnce(ctx)
			if event.Kind != "" && ctx.Err() == nil {
				runtime.EventsEmit(a.ctx, "network-recovery", event)
			}
			if waiting != (a.WaitPhase() != "") && ctx.Err() == nil {
				runtime.EventsEmit(a.ctx, "tray-change", "")
			}
			ticker.Reset(a.monitorInterval())
		}
	}
}

func (a *App) monitorInterval() time.Duration {
	if a.wanted.Load() && a.WaitPhase() != "" {
		return 500 * time.Millisecond
	}
	return 2 * time.Second
}

type recoveryEvent struct {
	Kind, Failure string
}

func recoveryFailure(err error) string {
	if err == nil {
		return ""
	}
	if stage, ok := err.(activationFailure); ok {
		return stage.Error()
	}
	if err == unavailable {
		return unavailable.Error()
	}
	return activationMessage(err).Error()
}

func (a *App) monitorOnce(ctx context.Context) (event recoveryEvent) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.wanted.Load() && !a.exiting.Load() && !time.Now().Before(a.nextCheck) {
		a.nextCheck = time.Now().Add(time.Minute)
		a.refreshDueLocked(ctx, false)
	}
	if a.wanted.Load() && !a.exiting.Load() {
		state, _ := desk.Send("status")
		if state != "connected" {
			a.tray.update(state, "")
		} else if a.tray.applied.Load() == iconIdle {
			a.syncConnectedIcon()
		}
		path := networkPath()
		now := time.Now()
		if path == "" && !a.recovery.wake && a.recovery.path != "" {
			event.Kind = "lost"
		}
		cmd := a.recovery.next(now, state, path)
		switch {
		case state == "connected":
			a.waitPhase.Store("")
		case state == desk.Offline:
			a.waitPhase.Store("service")
		case path == "":
			a.waitPhase.Store("network")
		case now.Before(a.recovery.retry):
			a.waitPhase.Store("retry")
		default:
			a.waitPhase.Store("starting")
		}
		if cmd != "" {
			if cmd == "connect" && a.beforeConnect {
				a.waitPhase.Store("refresh")
				a.refreshDueLocked(ctx, true)
				if !a.beforeConnect || !a.wanted.Load() || a.exiting.Load() || ctx.Err() != nil {
					return
				}
				a.beforeConnect = false
				if state, _ := desk.Send("status"); state != "disconnected" || networkPath() != a.recovery.candidate {
					return
				}
			}
			a.waitPhase.Store("starting")
			event.Kind = cmd
			err := a.controlLocked(cmd)
			event.Failure = recoveryFailure(err)
			if err == nil {
				a.waitPhase.Store("")
			} else {
				a.waitPhase.Store("retry")
			}
			a.recovery.result(time.Now(), err == nil)
		}
	}
	return event
}
func (a *App) syncConnectedIcon() {
	var opts routing
	if _, err := a.readRules(&opts); err == nil {
		a.tray.update("connected", opts.Mode)
	}
}

func (a *App) resumed() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.wanted.Load() {
		a.recovery = recoveryPlan{wake: true}
	}
}

func (a *App) show() {
	if runtime.WindowIsMinimised(a.ctx) {
		runtime.WindowUnminimise(a.ctx)
	}
	// On Windows Wails v2 Show raises the window synchronously and restores
	// normal z-order. WindowShow queues activation and can leave it behind.
	runtime.Show(a.ctx)
}
func (a *App) QuitApp() { go a.exit() }

func (a *App) exit() {
	if !a.exiting.CompareAndSwap(false, true) {
		return
	}
	if err := a.stopForExit(); err != nil {
		a.exiting.Store(false)
		a.show()
		return
	}
	a.allowQuit.Store(true)
	runtime.Quit(a.ctx)
}

// Stop the network session without changing the saved power state.
func (a *App) stopForExit() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.CancelChecks()
	a.cancelScheduled()
	a.wanted.Store(false)
	if a.Status() == "connected" {
		if err := a.controlLocked("disconnect"); err != nil {
			a.wanted.Store(true)
			return err
		}
	}
	return nil
}

// This local marker is independent of autostart and exported settings.
// Commit at connection time: Windows shutdown may skip the exit handler.
func (a *App) rememberSession(on bool) error {
	if a.root == "" {
		return settingsError
	}
	path := filepath.Join(a.root, "resume.session")
	if !on {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return settingsError
		}
		return nil
	}
	if a.resumeSession() {
		return nil
	}
	if err := os.WriteFile(path, []byte("on"), 0600); err != nil {
		return settingsError
	}
	return nil
}
func (a *App) resumeSession() bool {
	if a.root == "" {
		return false
	}
	raw, e := os.ReadFile(filepath.Join(a.root, "resume.session"))
	return e == nil && string(raw) == "on"
}

// Called under a.mu at startup and after updating the service in Settings.
func (a *App) restoreSession() {
	if a.Status() == "connected" {
		a.wanted.Store(true)
		_ = a.rememberSession(true)
		a.syncConnectedIcon()
		a.recovery.path = networkPath()
		return
	}
	if !a.resumeSession() || !desk.CanControl() || (layout.Portable && a.NetworkService() != "installed") {
		return
	}
	entries, err := a.entries()
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.Selected {
			a.beforeConnect = true
			a.waitPhase.Store("starting")
			a.wanted.Store(true)
			return
		}
	}
	_ = a.rememberSession(false)
}

// The first UI snapshot can arrive while OnDomReady is registering the tray.
// Whichever takes mu first establishes the session intent for both.
func (a *App) restoreStartupLocked() {
	if a.pendingRestore != nil {
		a.pendingRestore()
		a.pendingRestore = nil
	}
}

func resident(opts *options.App, hidden bool) {
	a := opts.Bind[0].(*App)
	prefs := a.Preferences()
	a.hideOnClose.Store(prefs.CloseToTray)
	opts.StartHidden = hidden
	ready := opts.OnDomReady
	monitor := !desk.ControlDisabled() && (layout.Portable || desk.CanControl())
	if monitor {
		a.pendingRestore = a.restoreSession
	}
	ctx, stop := context.WithCancel(context.Background())
	var once sync.Once
	opts.OnDomReady = func(window context.Context) {
		once.Do(func() {
			if !a.tray.start(a, opts.Title) && hidden {
				a.show()
			}
			if monitor {
				a.mu.Lock()
				a.restoreStartupLocked()
				a.mu.Unlock()
				go a.monitor(ctx)
				if layout.Portable {
					go a.monitorReleases(ctx)
				}
			}
		})
		if ready != nil {
			ready(window)
		}
	}
	opts.OnBeforeClose = func(ctx context.Context) bool {
		if a.allowQuit.Load() {
			return false
		}
		if a.exiting.Load() {
			return true
		}
		if a.hideOnClose.Load() && a.tray.available.Load() {
			runtime.WindowHide(ctx)
		} else {
			go a.exit()
		}
		return true
	}
	opts.OnShutdown = func(context.Context) {
		stop()
		a.CancelChecks()
		a.tray.stop()
	}
}
