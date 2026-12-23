package main

import (
	"context"
	"errors"
	"net"
	"slices"
	"time"

	"zakopw/internal/desk"
	"zakopw/internal/policy"
	"zakopw/internal/profiles"
)

func (a *App) ruleConnections() ([]string, error) {
	var opts routing
	rules, err := a.readRules(&opts)
	if err != nil || opts.Mode == "global" || !opts.AdvancedMode {
		return nil, err
	}
	return policy.ConnectionIDs(policy.ActiveRules(rules)), nil
}

// Keep the source available for rollback until a live switch succeeds.
// For an idle client Remove changes the selection and source atomically.
func (a *App) removeLocked(name string, list []profiles.Entry) error {
	return a.removeMatchingLocked(list, func(e profiles.Entry) bool { return e.Source == name }, func() error { return profiles.Remove(desk.DB(a.root), name) })
}
func (a *App) removeMatchingLocked(list []profiles.Entry, match func(profiles.Entry) bool, commit func() error) error {
	selected, next := "", ""
	removing := make(map[string]bool)
	pinned, err := a.ruleConnections()
	if err != nil {
		return err
	}
	for _, entry := range list {
		if match(entry) {
			if entry.Selected {
				selected = entry.ID
			}
			if slices.Contains(pinned, entry.ID) {
				removing[entry.ID] = true
			}
		} else if next == "" && !entry.Unsupported && !entry.SourceOnly {
			next = entry.ID
		}
	}
	connected := a.Status() == "connected"
	if selected != "" {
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
			if err := a.switchLocked(next, removing); err != nil {
				return err
			}
		}
	} else if connected && len(removing) > 0 {
		if err := a.controlWithoutLocked("reload", removing); err != nil {
			return err
		}
	}
	if err := commit(); err != nil {
		failed := errors.New("Не удалось удалить выбранные данные. Проверьте каталог подключений.")
		if connected && next != "" {
			if selected != "" {
				return errors.Join(failed, a.switchLocked(selected, nil))
			}
			if len(removing) > 0 {
				return errors.Join(failed, a.controlLocked("reload"))
			}
		}
		return failed
	}
	a.revision.Add(1)
	return nil
}

// Both the installed service and the lab controller read the selection on
// reload. Hold the same lock as the recovery monitor throughout the change.
func (a *App) switchLocked(id string, removing map[string]bool) error {
	a.wanted.Store(true)
	err := switchSelection(desk.DB(a.root), id, func(action string) error {
		if action == "reload" {
			return a.controlWithoutLocked(action, removing)
		}
		return a.controlLocked(action)
	}, a.Status)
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
