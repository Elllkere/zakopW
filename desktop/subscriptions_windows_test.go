package main

import (
	"context"
	"slices"
	"testing"
	"time"

	"zakopw/internal/profiles"
)

func TestSchedulePriority(t *testing.T) {
	due := profiles.Schedule{Hours: 2, Updated: 1000}
	entries := []profiles.Entry{
		{Subscription: true, Source: "one", Schedule: due},
		{Subscription: true, Source: "two", Schedule: due},
		{Subscription: true, Source: "two", Schedule: due, Selected: true},
		{Subscription: true, Source: "three"},
		{Source: "local", Schedule: due},
	}
	if len(dueSources(entries, time.Unix(8199, 0))) != 0 {
		t.Fatal("too early")
	}
	if got := dueSources(entries, time.Unix(8200, 0)); !slices.Equal(got, []string{"two", "one"}) {
		t.Fatal(got)
	}
}

func TestScheduleSessionGuard(t *testing.T) {
	a := App{root: t.TempDir(), ctx: t.Context()}
	a.wanted.Store(true)
	if a.canRefresh(false) || a.canRefresh(true) {
		t.Fatal("allowed during connection or recovery")
	}
	a.manualRefresh = true
	if err := a.Catalog("refresh", "sub", ""); err == nil || err.Error() != "Дождитесь завершения обновления." {
		t.Fatal(err)
	}
	a.manualRefresh = false
	if err := a.Catalog("refresh", "sub", ""); err == nil || err.Error() != "Не удалось изменить каталог. Проверьте ссылку и выбор активного подключения." || !a.wanted.Load() {
		t.Fatal("manual refresh should reach the catalog without stopping the session", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a.cancelRefresh = cancel
	a.nextCheck = time.Now().Add(time.Minute)
	a.cancelScheduled()
	if ctx.Err() == nil || !a.nextCheck.IsZero() {
		t.Fatal("manual command did not take priority")
	}
}
