package profiles

import (
	"path/filepath"
	"testing"
)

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
