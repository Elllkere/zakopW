package main

import (
	"encoding/json"
	"errors"
	"golang.org/x/sys/windows/registry"
	"os"
	"path/filepath"
	"strings"
	"zakopw/internal/desk"
	"zakopw/internal/layout"
)

const (
	runKey     = `Software\Microsoft\Windows\CurrentVersion\Run`
	optionsKey = `Software\zakopW`
	runName    = "zakopW"
)

type Preferences struct {
	AutoStart, CloseToTray bool
	// Accept older v1 settings files, never export or apply this option.
	LegacyConnect bool `json:"AutoConnect,omitempty"`
}

var settingsError = errors.New("Не удалось изменить настройку Windows. Проверьте права и запись автозапуска zakopW.")

func launchCommand() (string, error) {
	path, err := os.Executable()
	if err != nil || strings.Contains(path, `"`) {
		return "", settingsError
	}
	return `"` + path + `" --tray`, nil
}

func readPreferences() Preferences {
	p := Preferences{CloseToTray: true}
	if layout.Portable {
		if root, e := desk.Root(); e == nil {
			if data, e := os.ReadFile(filepath.Join(root, "preferences.json")); e == nil {
				_ = json.Unmarshal(data, &p)
				p.AutoStart, p.LegacyConnect = false, false
			}
		}
	} else if key, err := registry.OpenKey(registry.CURRENT_USER, optionsKey, registry.QUERY_VALUE); err == nil {
		defer key.Close()

		if v, _, err := key.GetIntegerValue("CloseToTray"); err == nil {
			p.CloseToTray = v != 0
		}
	}
	if key, err := registry.OpenKey(registry.CURRENT_USER, runKey, registry.QUERY_VALUE); err == nil {
		defer key.Close()
		value, kind, e := key.GetStringValue(runName)
		cmd, err := launchCommand()
		p.AutoStart = err == nil && e == nil && kind == registry.SZ && strings.EqualFold(value, cmd)
	}
	return p
}

func setLogin(enabled bool) error {
	cmd, err := launchCommand()
	if err != nil {
		return err
	}
	key, _, err := registry.CreateKey(registry.CURRENT_USER, runKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	value, kind, err := key.GetStringValue(runName)
	if errors.Is(err, registry.ErrNotExist) {
		if enabled {
			return key.SetStringValue(runName, cmd)
		}
		return nil
	}
	// Never overwrite another installation's command.
	if err != nil || kind != registry.SZ || !strings.EqualFold(value, cmd) {
		return settingsError
	}
	if !enabled {
		return key.DeleteValue(runName)
	}
	return nil
}

func (a *App) Preferences() Preferences { return readPreferences() }
func (a *App) SetLanguage(lang string)  { a.english.Store(lang == "en") }
func (a *App) SetPreference(name string, enabled bool) error {
	switch name {
	case "AutoStart":
		if setLogin(enabled) != nil {
			return settingsError
		}
	case "CloseToTray":
		if layout.Portable {
			raw, _ := json.Marshal(struct{ CloseToTray bool }{enabled})
			f, e := os.CreateTemp(a.root, "prefs-*.tmp")
			if e != nil {
				return settingsError
			}
			defer os.Remove(f.Name())
			_, e = f.Write(raw)
			if f.Close() != nil || e != nil || os.Rename(f.Name(), filepath.Join(a.root, "preferences.json")) != nil {
				return settingsError
			}
			a.hideOnClose.Store(enabled)
			return nil
		}
		key, _, err := registry.CreateKey(registry.CURRENT_USER, optionsKey, registry.SET_VALUE)
		if err != nil {
			return settingsError
		}
		defer key.Close()
		var value uint32
		if enabled {
			value = 1
		}
		if key.SetDWordValue(name, value) != nil {
			return settingsError
		}
		a.hideOnClose.Store(enabled)
	default:
		return settingsError
	}
	return nil
}
