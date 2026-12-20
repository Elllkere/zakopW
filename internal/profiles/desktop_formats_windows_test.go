package profiles

import (
	"path/filepath"
	"testing"
)

func TestDesktopUnsupportedProtocol(t *testing.T) {
	f := Formats{}
	path := filepath.Join(t.TempDir(), "catalog.db")
	const peer = "vless://384e2db8-42b6-49ad-9a7c-542ef2d03152@203.0.113.8:443?security=tls&type=tcp"
	const other = "unknown://example:hidden@203.0.113.1:1080#Demo"
	if f.ImportInto(path, "invalid", []byte(other), "") == nil {
		t.Fatal("manual unsupported import")
	}
	if err := f.ImportInto(path, "first", []byte(peer), ""); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := f.replace(path, "next", "https://example.test", []byte(other+"\n"+peer), &subscriptionUpdate{}); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := List(path)
	if err != nil || len(rows) != 3 || !rows[0].Selected || !rows[1].Unsupported || rows[1].Issue != "protocol" || rows[1].Host != "" {
		t.Fatal("unexpected availability")
	}
	if _, err := Lookup(path, []string{rows[1].ID}); err == nil || Select(path, rows[1].ID) == nil {
		t.Fatal("disabled entry accessible")
	}
	if _, _, err := f.EditConnection(path, Edit{ID: rows[0].ID, Replacement: other}); err == nil {
		t.Fatal("unsupported replacement")
	}
	if err := Remove(path, "first"); err != nil {
		t.Fatal(err)
	}
	active, err := Active(path)
	if err != nil || active.ID != rows[2].ID {
		t.Fatal("wrong fallback")
	}
}
