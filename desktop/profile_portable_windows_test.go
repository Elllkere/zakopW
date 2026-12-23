//go:build portable

package main

import (
	"os"
	"path/filepath"
	"testing"

	"zakopw/internal/desk"
)

func TestPortableLocalProfile(t *testing.T) {
	local := t.TempDir()
	t.Setenv("LOCALAPPDATA", local)
	root, err := desk.Root()
	if err != nil || root != filepath.Join(local, "zakopW-Portable") {
		t.Fatal("expected a dedicated user profile outside the executable directory")
	}
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	opts := windowOptions(root)
	app := opts.Bind[0].(*App)
	if app.root != root || opts.Windows.WebviewUserDataPath != filepath.Join(root, "WebView") {
		t.Fatal("unexpected application or WebView profile")
	}
	if err := app.SetPreference("CloseToTray", false); err != nil {
		t.Fatal(err)
	}
	if err := app.rememberSession(true); err != nil {
		t.Fatal(err)
	}
	reopened := App{root: root}
	if reopened.Preferences().CloseToTray || !reopened.resumeSession() {
		t.Fatal("failed to restore local preferences or session")
	}
	for _, invalid := range []string{"", "relative"} {
		t.Setenv("LOCALAPPDATA", invalid)
		if _, err := desk.Root(); err == nil {
			t.Fatal("should never fall back to the working directory")
		}
	}
}
