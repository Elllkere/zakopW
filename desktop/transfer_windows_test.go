package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"zakopw/internal/desk"
	"zakopw/internal/policy"
)

func TestSettingsRoundTrip(t *testing.T) {
	app := App{root: t.TempDir(), ctx: t.Context()}
	if e := app.ImportInto("SecretOrigin", "socks5://example:hidden-password@203.0.113.1:1080", ""); e != nil {
		t.Fatal(e)
	}
	original, _ := app.Load()
	dns := policy.DNSSettings{Protocol: "https", Route: "proxy", Provider: "custom:Home", Custom: []policy.DNSProvider{{Name: "Home", Protocol: "https", Address: "https://dns.example.test/personal-route"}}}
	rules := Rules{
		{Name: "Proxy", Action: "proxy", Connection: original.Entries[0].ID, Domains: []string{"discord", "// example.org"}, ExcludedDomains: []string{"starts:cdn."}},
		{Name: "Direct", Action: "direct", Processes: []string{"test.exe"}, Disabled: true},
	}
	if e := app.storeProfile(routing{Mode: "global", DNS: dns}, rules); e != nil {
		t.Fatal(e)
	}
	file, e := app.settingsFile("ru", true, false)
	if e != nil || file.DNS != nil {
		t.Fatal("private DNS opt-in required", e)
	}
	path := filepath.Join(t.TempDir(), "параметры.json")
	if e = app.writeSettings(path, file); e != nil {
		t.Fatal(e)
	}
	raw, _ := os.ReadFile(path)
	for _, secret := range []string{"SecretOrigin", "hidden-password", "203.0.113.1", "personal-route", "dns_protected"} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("private data exported")
		}
	}
	if app.writeSettings(desk.Rules(app.root), file) == nil {
		t.Fatal("export could overwrite local rules")
	}
	saved, e := readSettings(path)
	if e != nil || saved.Language != "ru" || !saved.Dark || saved.Mode != "global" {
		t.Fatal(e)
	}
	if e = app.storeProfile(routing{Mode: "selective", DNS: dns}, Rules{}); e != nil {
		t.Fatal(e)
	}
	if e = app.ApplySettings(saved, false); e != nil {
		t.Fatal(e)
	}
	view, e := app.Load()
	if e != nil || !view.DNS.Equal(dns) || view.Mode != "global" || len(view.Rules) != 2 || view.Rules[0].Name != "Proxy" || view.Rules[1].Name != "Direct" || view.Entries[0].ID != original.Entries[0].ID || !view.Entries[0].Selected {
		t.Fatal("bad restore", e)
	}
	if view.Rules[0].Disabled || !view.Rules[1].Disabled || len(view.Rules[0].ExcludedDomains) != 1 || view.Rules[0].ExcludedDomains[0] != "starts:cdn." {
		t.Fatal("rule state lost on import")
	}
	if len(view.Rules[0].Domains) != 2 || view.Rules[0].Domains[1] != "// example.org" {
		t.Fatal("paused domain lost on import")
	}
	if view.Rules[0].Connection != original.Entries[0].ID {
		t.Fatal("rule connection lost on import")
	}
	full, e := app.settingsFile("en", false, true)
	if e != nil || full.DNS == nil || !full.DNS.Equal(dns) {
		t.Fatal("DNS export", e)
	}
	if e = app.writeSettings(path, full); e != nil {
		t.Fatal(e)
	}
	full, e = readSettings(path)
	if e != nil {
		t.Fatal(e)
	}
	if e = app.store(Rules{}); e != nil {
		t.Fatal(e)
	}
	if e = app.ApplySettings(full, false); e != nil {
		t.Fatal(e)
	}
	raw, _ = os.ReadFile(desk.Rules(app.root))
	if strings.Contains(string(raw), "personal-route") || !strings.Contains(string(raw), "dns_protected") {
		t.Fatal("unprotected local DNS")
	}
	full.Rules[0].Action = "invalid"
	if app.ApplySettings(full, false) == nil {
		t.Fatal("invalid import accepted")
	}
	after, _ := os.ReadFile(desk.Rules(app.root))
	if string(after) != string(raw) {
		t.Fatal("partial import")
	}
}

func TestSettingsRejectInvalid(t *testing.T) {
	app := App{root: t.TempDir()}
	path := filepath.Join(app.root, "transfer.json")
	f, e := app.settingsFile("ru", false, false)
	if e != nil || app.writeSettings(path, f) != nil {
		t.Fatal("export")
	}
	raw, _ := os.ReadFile(path)
	good := string(raw)
	for _, bad := range []string{"", good + "{}", strings.Replace(good, settingsFormat, "future", 1), strings.Replace(good, "[]", "null", 1), strings.Replace(good, "{", "{\"url\":\"https://example.org\",", 1)} {
		if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readSettings(path); !errors.Is(err, invalidSettings) {
			t.Fatal("accepted invalid file", err)
		}
	}
	if err := os.Truncate(path, settingsLimit+1); err != nil {
		t.Fatal(err)
	}
	if _, err := readSettings(path); err == nil {
		t.Fatal("oversize file")
	}
}

func TestSettingsPrefRollback(t *testing.T) {
	for _, fail := range []string{"CloseToTray", "commit", ""} {
		state := map[string]bool{}
		failure := errors.New("test error")
		set := func(name string, v bool) error {
			if fail == name {
				return failure
			}
			state[name] = v
			return nil
		}
		err := withStartupOptions(Preferences{}, Preferences{AutoStart: true, CloseToTray: true}, set, func() error {
			if fail == "commit" {
				return failure
			}
			return nil
		})
		if (err == nil) != (fail == "") {
			t.Fatal(err)
		}
		for _, key := range []string{"AutoStart", "CloseToTray"} {
			if state[key] != (fail == "") {
				t.Fatal("bad preference state", key)
			}
		}
	}
}

func TestTrayChoices(t *testing.T) {
	items := trayItems(false, false, false, "selective")
	if len(items) != 4 || items[3].action != "quit" || items[0].action != "connect" || !items[0].disabled || !items[1].checked || items[2].checked {
		t.Fatal(items)
	}
	items = trayItems(true, true, false, "global")
	if items[0].label != "Disconnect" || items[0].disabled || items[1].label != "Selective" || items[1].checked || !items[2].checked {
		t.Fatal(items)
	}
	app := App{root: t.TempDir()}
	if app.trayAction("global") != nil || app.Revision() != 1 || !app.trayItems()[2].checked {
		t.Fatal("mode")
	}
	if app.trayAction("global") != nil || app.Revision() != 1 {
		t.Fatal("redundant reload")
	}
	if app.trayAction("reload") == nil || app.trayAction("select") == nil {
		t.Fatal("unexpected action")
	}
}
