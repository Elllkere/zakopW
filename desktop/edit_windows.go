package main

import (
	"errors"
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
	return parseClipboard(raw, profiles.Formats{})
}

func parseClipboard(raw string, formats profiles.Formats) ClipboardData {
	if len(raw) > 4<<20 {
		return ClipboardData{}
	}
	raw = strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
	if profiles.ValidSubscriptionURL(raw) {
		return ClipboardData{raw, true}
	}
	if _, err := formats.Parse([]byte(raw)); err == nil {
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
	return parseClipboard(raw, a.formats)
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
	if state == "waiting" || (state != "connected" && a.wanted.Load()) {
		current, e := profiles.Active(path)
		if e != nil || current.ID == edit.ID {
			return errors.New("Дождитесь восстановления подключения.")
		}
	}
	reload, restore, e := a.formats.EditConnection(path, edit)
	switch {
	case errors.Is(e, profiles.ErrDuplicate):
		return errors.New("Такое подключение уже есть в этом источнике.")
	case e != nil:
		return errors.New("Проверьте название, адрес, порт или ссылку подключения.")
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
