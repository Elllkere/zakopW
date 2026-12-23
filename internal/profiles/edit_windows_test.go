package profiles

import (
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

func TestEditPinnedConnection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "edit.db")
	if err := Import(path, "main", []byte(a+"\n"+b)); err != nil {
		t.Fatal(err)
	}
	list, err := List(path)
	if err != nil || len(list) != 2 || list[1].Selected {
		t.Fatal("expected second profile")
	}
	edit := Edit{ID: list[1].ID, Label: list[1].Label, Host: "changed.example.org", Port: 1081}
	reload, restore, err := EditRoutedConnection(path, edit, true)
	if err != nil || !reload || restore == nil || restore() != nil {
		t.Fatal("could not restore pinned connection", err)
	}
	rows, err := List(path)
	if err != nil || rows[1].Host != list[1].Host || !rows[0].Selected {
		t.Fatal("rollback changed the default or pinned profile")
	}
}

func TestEditManual(t *testing.T) {
	path := filepath.Join(t.TempDir(), "edit.db")
	if err := Import(path, "main", []byte(b+"\n"+a)); err != nil {
		t.Fatal(err)
	}
	old, _ := Active(path)
	edit := Edit{ID: old.ID, Host: "Server.Example.org", Label: "example", Port: 1081}
	reload, restore, err := EditConnection(path, edit)
	if err != nil || !reload || restore == nil {
		t.Fatal(err)
	}
	next, _ := Active(path)
	if next.ID != old.ID || next.Host != "server.example.org" || next.Password == "" || next.Password != old.Password || next.Port != 1081 {
		t.Fatal("manual edit lost identity or secrets")
	}
	if err = restore(); err != nil {
		t.Fatal(err)
	}
	if restored, _ := Active(path); restored != old {
		t.Fatal("rollback failed")
	}
	edit.Host = old.Host
	edit.Port = old.Port
	if reload, _, err = EditConnection(path, edit); err != nil || reload {
		t.Fatal("rename should not reconnect")
	}
	for _, bad := range []string{a, b + "\n" + a, "bogus"} {
		if _, _, err = EditConnection(path, Edit{ID: old.ID, Replacement: bad}); err == nil {
			t.Fatal("accepted duplicate or invalid link")
		}
	}
	if reload, _, err = EditConnection(path, Edit{ID: old.ID, Replacement: hybridVL}); err != nil || !reload {
		t.Fatal(err)
	}
	if err = restore(); err == nil {
		t.Fatal("stale rollback succeeded")
	}
	list, _ := List(path)
	if len(list) != 2 || list[0].ID != old.ID || list[0].Scheme != "vless" || list[1].Label != "Alpha" {
		t.Fatal("unexpected list")
	}
}

func TestEditSubscriptionInPlace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "feed.db")
	if err := replace(path, "feed", "https://example.org", []byte(b), nil); err != nil {
		t.Fatal(err)
	}
	if err := EditGroup(path, "", "group"); err != nil {
		t.Fatal(err)
	}
	old, _ := Active(path)
	_, groups, _ := ListGroups(path)
	if err := Move(path, old.ID, groups[0].ID); err != nil {
		t.Fatal(err)
	}
	edit := Edit{ID: old.ID, Host: old.Host, Port: 1081, Label: "local"}
	reload, undo, err := EditConnection(path, edit)
	if err != nil || !reload || undo == nil {
		t.Fatal("expected live change")
	}
	if err = undo(); err != nil {
		t.Fatal(err)
	}
	if after, _ := Active(path); after != old {
		t.Fatal("rollback")
	}
	if _, _, err = EditConnection(path, edit); err != nil {
		t.Fatal(err)
	}
	edit.Port++
	if _, _, err = EditConnection(path, edit); err != nil {
		t.Fatal(err)
	}
	list, _ := List(path)
	if len(list) != 1 || list[0].ID != old.ID || !list[0].Selected || !list[0].Subscription || list[0].Group != groups[0].ID || list[0].Port != 1082 || list[0].Label != "local" {
		t.Fatal("edit changed membership or copied")
	}
	if err := replace(path, "feed", "https://example.org", []byte("not a list"), nil); err == nil {
		t.Fatal("bad refresh")
	}
	if after, _ := Active(path); after.Port != 1082 {
		t.Fatal("failed refresh lost edit")
	}
	if _, _, err = EditConnection(path, Edit{ID: old.ID, Replacement: hybridVL}); err != nil {
		t.Fatal(err)
	}
	if err := replace(path, "feed", "https://example.org", []byte(a+"\n"+b), nil); err != nil {
		t.Fatal(err)
	}
	if after, _ := Active(path); after != old {
		t.Fatal("provider did not restore original selection")
	}
	list, _ = List(path)
	if len(list) != 2 || list[1].Group != groups[0].ID || !list[1].Selected {
		t.Fatal("membership lost on refresh")
	}
	if err = undo(); err == nil {
		t.Fatal("stale rollback succeeded")
	}
}

func TestEditFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "editor.db")
	links := []string{
		hybridVL + "&fm=" + url.QueryEscape(fragmentFixture),
		transportPeer + "grpc&serviceName=test&mode=multi&authority=example.org",
		transportPeer + "xhttp&mode=stream-up&path=%2Fa&host=example.org",
		"hy2://demo@203.0.113.8:443?obfs=salamander&obfs-password=test&sni=example.org",
		"ss://aes-256-gcm:demo@203.0.113.8:443",
		"socks5://trial:demo@203.0.113.8:1080",
		"trojan://demo@203.0.113.8:443?type=ws&path=%2Fa&sni=example.org",
	}
	if err := Import(path, "manual", []byte(strings.Join(links, "\n"))); err != nil {
		t.Fatal(err)
	}
	rows, err := List(path)
	if err != nil || len(rows) != len(links) {
		t.Fatal("missing manual rows")
	}
	for _, row := range rows {
		f, err := FieldsForEdit(path, row.ID)
		if err != nil || f.User != "" || f.Password != "" || f.ObfsPassword != "" {
			t.Fatal("editor disclosed credentials or failed")
		}
		edit := Edit{ID: row.ID, Label: row.Label, Host: row.Host, Port: row.Port, Fields: &f}
		if reload, _, err := EditConnection(path, edit); err != nil || reload {
			t.Fatal("unchanged fields", row.Scheme, err)
		}
		switch f.Scheme {
		case "vless":
			switch f.Transport {
			case "tcp":
				if len(f.Fragments) != 2 {
					t.Fatal("lost mask")
				}
				f.ShortID = "abcd"
				f.Fragments[0].Lengths = "22,30-50"
				f.User = "e27ff672-2667-490d-bfcf-2ac06d507ee1"
			case "grpc":
				f.ServiceName = "changed"
			case "xhttp":
				f.Mode = "packet-up"
			}
		case "socks5":
			f.Auth = false
		case "ss":
			f.Method = "aes-128-gcm"
		case "trojan":
			f.Path = "/new"
		case "hysteria2":
			f.ObfsPassword = "new"
		}
		if reload, _, err := EditConnection(path, edit); err != nil || reload != row.Selected {
			t.Fatal("save failed", row.Scheme, err)
		}
		result, err := Lookup(path, []string{row.ID})
		if err != nil {
			t.Fatal(err)
		}
		s := result[0]
		if s.Scheme == "vless" {
			if s.Transport == "tcp" && (s.ShortID != "abcd" || s.User != f.User || s.Fragments[0].Lengths != "22,30-50") ||
				s.Transport == "grpc" && s.ServiceName != "changed" || s.Transport == "xhttp" && s.Mode != "packet-up" {
				t.Fatal("lost transport edit")
			}
		} else if s.Scheme == "socks5" {
			if s.User != "" || s.Password != "" {
				t.Fatal("auth not removed")
			}
		} else if s.Password != "demo" || s.Scheme == "ss" && s.Method != "aes-128-gcm" || s.Scheme == "trojan" && s.Path != "/new" || s.Scheme == "hysteria2" && s.ObfsPassword != "new" {
			t.Fatal("invalid credentials or protocol fields")
		}
	}
}

func TestEditFieldsValidationAndRefresh(t *testing.T) {
	path := filepath.Join(t.TempDir(), "editor.db")
	refresh := func() {
		if err := replace(path, "feed", "https://example.test", []byte(hybridVL), nil); err != nil {
			t.Fatal(err)
		}
	}
	refresh()
	old, _ := Active(path)
	f, err := FieldsForEdit(path, old.ID)
	if err != nil {
		t.Fatal(err)
	}
	edit := Edit{ID: old.ID, Label: old.Label, Host: old.Host, Port: old.Port, Fields: &f}
	initial := f
	for _, bad := range []ConnectionFields{
		{Scheme: "trojan", Transport: "tcp"},
		{Scheme: "socks5", Auth: true},
		{Scheme: "unknown"},
	} {
		f = bad
		if _, _, err := EditConnection(path, edit); err == nil {
			t.Fatal("accepted invalid protocol or missing credentials")
		}
	}
	f = initial
	for _, layers := range [][]Fragment{{{Lengths: "0"}}, {{Lengths: "10", Delays: "1001"}}, {{Lengths: "20"}, {}, {Lengths: "10"}}, make([]Fragment, 5)} {
		f.Fragments = layers
		if _, _, err := EditConnection(path, edit); err == nil {
			t.Fatal("accepted invalid fragments")
		}
	}
	f = initial
	f.SNI = "changed.example.org"
	if reload, _, err := EditConnection(path, edit); err != nil || !reload {
		t.Fatal("edit subscription", err)
	}
	next, _ := Active(path)
	if next.SNI != f.SNI || next.User != old.User || next.ID != old.ID {
		t.Fatal("lost selection or credentials")
	}
	refresh()
	if got, err := Active(path); err != nil || got != old {
		t.Fatal("original not restored")
	}
}
