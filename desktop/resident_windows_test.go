package main

import (
	"errors"
	"testing"
	"time"
	"unsafe"

	"zakopw/internal/desk"
)

func TestSplitVPNRecovery(t *testing.T) {
	now := time.Unix(1000, 0)
	p := recoveryPlan{path: "home", candidate: "home"}
	if p.next(now, "connected", "home") != "" {
		t.Fatal("an unrelated split route must not trigger a restart")
	}
	if p.next(now, "connected", "new-dns") != "" || p.next(now.Add(2*time.Second), "connected", "new-dns") != "reload" {
		t.Fatal("expected a reload only after the new DNS path stabilizes")
	}
	p.result(now, false)
	if p.next(now, "disconnected", "new-dns") != "" || p.next(p.retry, "disconnected", "new-dns") != "connect" {
		t.Fatal("failed reload did not back off and reconnect")
	}
	if recoveryFailure(nil) != "" || recoveryFailure(activationFailure{activationMessage(desk.ErrDNSRules)}) != "Не удалось применить правила DNS в Windows." ||
		recoveryFailure(activationFailure{activationMessage(desk.ErrRoutes)}) != "Не удалось настроить маршруты TUN." ||
		recoveryFailure(errors.New("private details")) != "Клиент отклонил команду. Проверьте подключение и пути к приложениям." {
		t.Fatal("recovery event did not preserve fixed stage messages")
	}
}

func TestRecoveryPlan(t *testing.T) {
	var p recoveryPlan
	now := time.Unix(1000, 0)
	check := func(state, path, want string) {
		t.Helper()
		if got := p.next(now, state, path); got != want {
			t.Fatalf("%s %q: got %q want %q", state, path, got, want)
		}
		now = now.Add(2 * time.Second)
	}
	check("offline", "A", "")
	check("offline", "A", "")
	check("disconnected", "A", "connect")
	p.result(now, true)
	check("connected", "A", "")
	check("connected", "B", "")
	check("connected", "A", "")
	check("connected", "A", "")
	check("connected", "B", "")
	check("connected", "B", "reload")
	p.result(now, true)
	check("connected", "B", "")
	check("disconnected", "", "")
	check("connected", "B", "")
	check("connected", "B", "reload")
	p.result(now, true)
	check("disconnected", "B", "connect")
	for i := 0; i < 8; i++ {
		p.result(now, false)
		delay := min((2<<i)*time.Second, 30*time.Second)
		if p.retry.Sub(now) != delay {
			t.Fatal(p.delay)
		}
		check("disconnected", "B", "")
		now = p.retry
		check("disconnected", "B", "connect")
	}
	p.result(now, true)
	if p.delay != 0 || p.wake {
		t.Fatal("did not reset")
	}
}
func TestFirstSnapshotRestoresSessionOnce(t *testing.T) {
	if !desk.ControlDisabled() {
		t.Skip("requires an isolated controller")
	}
	for _, order := range []string{"snapshot first", "tray first"} {
		t.Run(order, func(t *testing.T) {
			a := &App{root: t.TempDir()}
			calls := 0
			a.pendingRestore = func() {
				calls++
				a.waitPhase.Store("starting")
				a.wanted.Store(true)
			}
			trayReady := func() {
				a.mu.Lock()
				defer a.mu.Unlock()
				a.restoreStartupLocked()
			}
			if order == "tray first" {
				trayReady()
			}
			s, err := a.Load()
			if err != nil || s.State != "waiting" || a.WaitPhase() != "starting" {
				t.Fatalf("first snapshot: %q, phase %q, err %v", s.State, a.WaitPhase(), err)
			}
			a.wanted.Store(false)
			if order == "snapshot first" {
				trayReady()
			}
			if _, err := a.Load(); err != nil || calls != 1 || a.wanted.Load() {
				t.Fatalf("restore ran %d times, err %v", calls, err)
			}
		})
	}
}

func TestStartupPolling(t *testing.T) {
	a := new(App)
	a.wanted.Store(true)
	a.waitPhase.Store("starting")
	if a.monitorInterval() > 500*time.Millisecond {
		t.Fatal("slow startup")
	}
	a.waitPhase.Store("")
	if a.monitorInterval() != 2*time.Second {
		t.Fatal("active polling")
	}
	a.waitPhase.Store("network")
	a.wanted.Store(false)
	if a.monitorInterval() != 2*time.Second {
		t.Fatal("cancelled polling")
	}
}
func TestResumeIntent(t *testing.T) {
	a := new(App)
	a.resumed()
	if a.recovery.wake || a.wanted.Load() {
		t.Fatal("resumed after manual disconnect")
	}
	a.wanted.Store(true)
	a.resumed()
	if !a.recovery.wake {
		t.Fatal("lost wake")
	}
}
func TestTrayLayout(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) == 8 && (unsafe.Sizeof(iconData{}) != 976 || unsafe.Sizeof(windowClass{}) != 80 || unsafe.Sizeof(windowMessage{}) != 48) {
		t.Fatal("Win64 layout")
	}
}
