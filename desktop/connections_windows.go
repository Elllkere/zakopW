package main

import (
	"context"
	"errors"
	"net"
	"time"

	"zakopw/internal/desk"
	"zakopw/internal/profiles"
)

// Keep the source available for rollback until a live switch succeeds.
// For an idle client Remove changes the selection and source atomically.
func (a *App) removeLocked(name string, list []profiles.Entry) error {
	return a.removeMatchingLocked(list, func(e profiles.Entry) bool { return e.Source == name }, func() error { return profiles.Remove(desk.DB(a.root), name) })
}
func (a *App) removeMatchingLocked(list []profiles.Entry, match func(profiles.Entry) bool, commit func() error) error {
	selected, next := false, ""
	for _, entry := range list {
		if match(entry) {
			selected = selected || entry.Selected
		} else if next == "" && !entry.Unsupported && !entry.SourceOnly {
			next = entry.ID
		}
	}
	if selected {
		connected := a.Status() == "connected"
		if next == "" {
			if connected {
				if err := a.controlLocked("disconnect"); err != nil {
					return err
				}
			}
			if err := a.rememberSession(false); err != nil {
				return err
			}
			a.wanted.Store(false)
			a.beforeConnect = false
			a.recovery = recoveryPlan{}
		} else if connected {
			if err := a.switchLocked(next); err != nil {
				return err
			}
		}
	}
	if err := commit(); err != nil {
		return errors.New("Не удалось удалить выбранные данные. Проверьте каталог подключений.")
	}
	a.revision.Add(1)
	return nil
}

// Both the installed service and the lab controller read the selection on
// reload. Hold the same lock as the recovery monitor throughout the change.
func (a *App) switchLocked(id string) error {
	a.wanted.Store(true)
	err := switchSelection(desk.DB(a.root), id, a.controlLocked, a.Status)
	a.revision.Add(1)
	if err == nil {
		a.recovery = recoveryPlan{path: networkPath()}
	}
	return err
}

func switchSelection(path, id string, control func(string) error, status func() string) error {
	restore, err := profiles.SelectForReload(path, id)
	if err != nil {
		return errors.New("Подключение не найдено. Обновите список.")
	}
	if err = control("reload"); err == nil {
		return nil
	}
	if restore() != nil {
		return errors.New("Не удалось восстановить выбор. Проверьте активное подключение.")
	}
	// If validation rejected the new plan, the previous session is still up.
	// Otherwise reconnect it now, or let the resident monitor retry.
	if status() != "connected" {
		if control("connect") != nil {
			return errors.New("Не удалось переключиться. Восстанавливаем прежнее подключение.")
		}
	}
	return errors.New("Не удалось переключиться. Сохранено прежнее подключение.")
}

func measureTCP(ctx context.Context, address string) int64 {
	d := net.Dialer{Timeout: 4 * time.Second}
	start := time.Now()
	conn, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		return -1
	}
	ms := time.Since(start).Milliseconds()
	conn.Close()
	return max(ms, 1)
}
