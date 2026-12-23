package main

import (
	"errors"
	"slices"
	"strings"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"zakopw/internal/desk"
	"zakopw/internal/profiles"
)

type ClipboardData struct {
	Text         string
	Subscription bool
}

func clipboardData(raw string) ClipboardData {
	if len(raw) > 4<<20 {
		return ClipboardData{}
	}
	raw = strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
	if profiles.ValidSubscriptionURL(raw) {
		return ClipboardData{raw, true}
	}
	if _, err := profiles.Parse([]byte(raw)); err == nil {
		return ClipboardData{raw, false}
	}
	return ClipboardData{}
}

// Only called on explicit paste. Never return arbitrary clipboard contents or
// a parser/transport error, which could contain credentials.
func (a *App) Paste() ClipboardData {
	raw, err := runtime.ClipboardGetText(a.ctx)
	if err != nil {
		return ClipboardData{}
	}
	return clipboardData(raw)
}

func (a *App) ConnectionFields(id string, member int) (profiles.ConnectionFields, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	fields, err := profiles.MemberFields(desk.DB(a.root), id, member)
	if err != nil {
		return profiles.ConnectionFields{}, unavailable
	}
	return fields, nil
}

func (a *App) EditConnection(edit profiles.Edit) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.exiting.Load() {
		return unavailable
	}
	a.cancelScheduled()
	state := a.Status()
	path := desk.DB(a.root)
	ids, err := a.ruleConnections()
	if err != nil {
		return err
	}
	pinned := slices.Contains(ids, edit.ID)
	if state == "waiting" || (state != "connected" && a.wanted.Load()) {
		current, e := profiles.Active(path)
		if e != nil || current.ID == edit.ID || pinned {
			return errors.New("Дождитесь восстановления подключения.")
		}
	}
	reload, restore, e := profiles.EditRoutedConnection(path, edit, pinned)
	switch {
	case errors.Is(e, profiles.ErrDuplicate):
		return errors.New("Такое подключение уже есть в этом источнике.")
	case e != nil:
		return errors.New("Проверьте параметры подключения и их совместимость с выбранным протоколом.")
	}
	a.revision.Add(1)
	if !reload || state != "connected" {
		return nil
	}
	a.wanted.Store(true)
	if a.controlLocked("reload") == nil {
		a.recovery = recoveryPlan{path: networkPath()}
		return nil
	}
	if restore() != nil {
		return errors.New("Не удалось вернуть параметры. Проверьте активное подключение.")
	}
	if a.Status() != "connected" {
		_ = a.controlLocked("connect")
	}
	return errors.New("Не удалось применить изменения. Возвращены прежние параметры.")
}

func (a *App) RevealConnection(id string, member int, field string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return profiles.RevealForEdit(desk.DB(a.root), id, member, field)
}
func (a *App) ConnectionIssue(edit profiles.Edit) string { return profiles.EditIssue(edit) }
