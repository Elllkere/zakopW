package profiles

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSubscriptionGroups(t *testing.T) {
	path := filepath.Join(t.TempDir(), "groups.db")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	list := func() ([]Entry, []Group) {
		t.Helper()
		entries, groups, e := ListGroups(path)
		must(e)
		return entries, groups
	}
	must(EditGroup(path, "", "Европа"))
	must(EditGroup(path, "", "Backup"))
	if !errors.Is(EditGroup(path, "", "  европа "), ErrGroup) {
		t.Fatal("duplicate group")
	}
	_, groups := list()
	first, other := groups[0].ID, groups[1].ID
	url := "https://example.test"
	must(replace(path, "sub", url, []byte(a+"\n"+b), &subscriptionUpdate{group: &first}))
	items, groups := list()
	if !items[0].Selected || groups[0].Last != items[0].ID || items[1].Group != first {
		t.Fatal("initial selection")
	}
	selected := items[0].ID
	must(Move(path, items[1].ID, other))
	must(replace(path, "sub", url, []byte(b+"\n"+hybridVL+"\n"+a), nil))
	items, groups = list()
	if items[0].Group != other || !items[0].Moved || items[1].Group != first || items[2].ID != selected || groups[0].Last != selected {
		t.Fatal("lost overrides on refresh")
	}
	must(Select(path, items[0].ID))
	must(EditGroup(path, first, "Запад"))
	items, groups = list()
	if groups[0].Last != selected || groups[1].Last != items[0].ID || groups[0].Name != "Запад" {
		t.Fatal("group selection")
	}
	empty := ""
	must(SetSubscription(path, "sub", true, 0, &empty))
	items, _ = list()
	if items[0].Group != other || items[1].Group != "" || items[1].SourceGroup != "" {
		t.Fatal("changing source group")
	}
	must(SetSubscription(path, "sub", true, 0, &first))
	must(DeleteGroup(path, other))
	items, _ = list()
	if items[0].Group != "" || !items[0].Selected || items[1].Group != first {
		t.Fatal("deletion changed connections")
	}
	must(Move(path, items[0].ID, "inherit"))
	items, _ = list()
	if items[0].Group != first || items[0].Moved {
		t.Fatal("restore inheritance")
	}
	if !errors.Is(Move(path, items[0].ID, other), ErrGroup) {
		t.Fatal("stale group")
	}
	raw, e := os.ReadFile(path)
	must(e)
	if bytes.Contains(raw, []byte("Запад")) || bytes.Contains(raw, []byte("Backup")) {
		t.Fatal("plaintext group name")
	}
	must(DeleteGroup(path, first))
	items, groups = list()
	if len(groups) != 0 || len(items) != 3 || items[0].Group != "" || !items[0].Selected {
		t.Fatal("group removal lost servers")
	}
}
