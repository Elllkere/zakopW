package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"unicode/utf8"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"zakopw/internal/desk"
	"zakopw/internal/policy"
)

// A portable file is a whitelist. It never contains the connection catalog,
// subscription URLs, network adapter state or the local DPAPI envelope.
type SettingsFile struct {
	GlobalBypass *policy.GlobalBypass `json:"global_bypass,omitempty"`
	Format       string               `json:"format"`
	Syntax       string               `json:"domain_syntax"`
	Language     string               `json:"language"`
	Dark         bool                 `json:"dark"`
	Mode         string               `json:"mode"`
	Rules        Rules                `json:"rules"`
	DNS          *policy.DNSSettings  `json:"dns,omitempty"`
	Preferences  *Preferences         `json:"preferences"`
}

const settingsFormat = "zakopW-settings-v1"
const settingsLimit = 8 << 20

var (
	invalidSettings    = errors.New("Не удалось прочитать настройки. Выберите JSON-файл настроек zakopW до 8 МиБ.")
	exportError        = errors.New("Не удалось сохранить файл. Выберите доступную папку и имя с расширением .json.")
	prefsRollbackError = errors.New("Проверьте параметры запуска. Не все изменения удалось отменить.")
)

func (f SettingsFile) valid() bool {
	return f.Format == settingsFormat && f.Syntax == policy.DomainSyntax && (f.Language == "ru" || f.Language == "en") &&
		(f.Mode == "selective" || f.Mode == "global") && f.Rules != nil && f.Preferences != nil && (f.DNS == nil || f.DNS.Valid())
}

func (a *App) settingsFile(lang string, dark, includeCustom bool) (SettingsFile, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var opts routing
	rules, err := a.readRules(&opts)
	if err != nil {
		return SettingsFile{}, err
	}
	prefs := a.Preferences()
	f := SettingsFile{GlobalBypass: &opts.GlobalBypass, Format: settingsFormat, Syntax: policy.DomainSyntax, Language: lang, Dark: dark, Preferences: &prefs, Rules: rules, Mode: opts.Mode}
	if len(opts.DNS.Custom) == 0 || includeCustom {
		f.DNS = &opts.DNS
	}
	if !f.valid() {
		return SettingsFile{}, invalidSettings
	}
	return f, nil
}

func readSettings(path string) (SettingsFile, error) {
	file, err := os.Open(path)
	if err != nil {
		return SettingsFile{}, invalidSettings
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > settingsLimit {
		return SettingsFile{}, invalidSettings
	}
	raw, err := io.ReadAll(io.LimitReader(file, settingsLimit+1))
	defer clear(raw)
	if err != nil || len(raw) > settingsLimit || !utf8.Valid(raw) {
		return SettingsFile{}, invalidSettings
	}
	var f SettingsFile
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))))
	dec.DisallowUnknownFields()
	if dec.Decode(&f) != nil || dec.Decode(new(any)) != io.EOF || !f.valid() {
		return SettingsFile{}, invalidSettings
	}
	f.Preferences.LegacyConnect = false
	return f, nil
}

func (a *App) writeSettings(path string, f SettingsFile) error {
	if filepath.Ext(path) == "" {
		path += ".json"
	}
	if !strings.EqualFold(filepath.Ext(path), ".json") || strings.EqualFold(filepath.Clean(path), desk.Rules(a.root)) {
		return exportError
	}
	// Do not replace the live rules via a junction or an alternative spelling.
	if st, err := os.Stat(path); err == nil {
		if live, e := os.Stat(desk.Rules(a.root)); e == nil && os.SameFile(st, live) {
			return exportError
		}
	}
	raw, err := json.MarshalIndent(f, "", "  ")
	defer clear(raw)
	if err != nil || len(raw) > settingsLimit {
		return exportError
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".zakopW-*.tmp")
	if err != nil {
		return exportError
	}
	defer os.Remove(temp.Name())
	_, err = temp.Write(raw)
	if temp.Close() != nil || err != nil || os.Rename(temp.Name(), path) != nil {
		return exportError
	}
	return nil
}

func settingsFilters() []runtime.FileFilter {
	return []runtime.FileFilter{{DisplayName: "zakopW (*.json)", Pattern: "*.json"}}
}

func (a *App) ExportSettings(lang string, dark, includeCustom bool) (bool, error) {
	f, err := a.settingsFile(lang, dark, includeCustom)
	if err != nil {
		return false, err
	}
	title := "Экспорт настроек"
	if a.english.Load() {
		title = "Export settings"
	}
	path, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{Title: title, DefaultFilename: "zakopW-settings.json", Filters: settingsFilters()})
	if err != nil {
		return false, exportError
	}
	if path == "" {
		return false, nil
	}
	err = a.writeSettings(path, f)
	return err == nil, err
}

func (a *App) OpenSettings() (*SettingsFile, error) {
	title := "Импорт настроек"
	if a.english.Load() {
		title = "Import settings"
	}
	path, err := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{Title: title, Filters: settingsFilters()})
	if err != nil {
		return nil, invalidSettings
	}
	if path == "" {
		return nil, nil
	}
	f, err := readSettings(path)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	var opts routing
	if _, err = a.readRules(&opts); err != nil {
		return nil, err
	}
	if f.DNS != nil {
		opts.DNS = *f.DNS
	}
	if err = a.validateRules(f.Rules, opts.DNS); err != nil {
		return nil, invalidSettings
	}
	return &f, nil
}

// Apply the exact preview, never reopen a potentially changed external file.
// Startup preferences require a separate explicit opt-in.
func (a *App) ApplySettings(f SettingsFile, withPreferences bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.exiting.Load() {
		return unavailable
	}
	if !f.valid() {
		return invalidSettings
	}
	var previous routing
	old, err := a.readRules(&previous)
	if err != nil {
		return err
	}
	opts := previous
	opts.Mode = f.Mode
	if f.GlobalBypass != nil {
		opts.GlobalBypass = *f.GlobalBypass
	}
	if f.DNS != nil {
		opts.DNS = *f.DNS
	}
	if err = a.validateRules(f.Rules, opts.DNS); err != nil {
		return invalidSettings
	}
	commit := func() error { return a.commitRouting(previous, old, opts, f.Rules, !reflect.DeepEqual(old, f.Rules)) }
	if !withPreferences {
		return commit()
	}
	return withStartupOptions(a.Preferences(), *f.Preferences, a.SetPreference, commit)
}

func withStartupOptions(old, next Preferences, set func(string, bool) error, commit func() error) (err error) {
	for _, item := range []struct {
		name     string
		from, to bool
	}{
		{"AutoStart", old.AutoStart, next.AutoStart},
		{"CloseToTray", old.CloseToTray, next.CloseToTray},
	} {
		if item.from == item.to {
			continue
		}
		if err = set(item.name, item.to); err != nil {
			return err
		}
		defer func() {
			if err != nil && set(item.name, item.from) != nil {
				err = prefsRollbackError
			}
		}()
	}
	return commit()
}
