package profiles

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

func TestMixedSubscriptionAndGroupRemoval(t *testing.T) {
	path := filepath.Join(t.TempDir(), "list.db")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	list := func() ([]Entry, []Group) { t.Helper(); items, g, err := ListGroups(path); must(err); return items, g }
	const url = "https://example.test"
	const unknown = "other://hidden-user:private-password@example.org#Display%20name"
	mixed := []byte(base64.StdEncoding.EncodeToString([]byte(unknown + "\n" + a + "\r\nvmess://eyJwcyI6IkJldGEifQ==\n")))
	if _, err := Parse(mixed); err == nil {
		t.Fatal("manual import should reject unknown protocol")
	}
	group := SubscriptionGroup
	must(replace(path, "Mixed", url, mixed, &subscriptionUpdate{group: &group, schedule: Schedule{Follow: true}}))
	rows, g := list()
	if len(g) != 1 || g[0].Name != "Mixed" || len(rows) != 3 || rows[0].Group != g[0].ID || !rows[0].Unsupported || rows[0].Label != "Display name" || rows[0].Host != "" || !rows[1].Selected || !rows[2].Unsupported || rows[2].Label != "Beta" {
		t.Fatal("mixed list")
	}
	data, _ := json.Marshal(rows)
	if strings.Contains(string(data), "private-password") {
		t.Fatal("exposed authority")
	}
	id := rows[0].ID
	if Select(path, id) == nil {
		t.Fatal("selected unavailable entry")
	}
	if _, err := SelectForReload(path, id); err == nil {
		t.Fatal("activated unavailable entry")
	}
	if _, err := Lookup(path, []string{id}); err == nil {
		t.Fatal("probed unavailable entry")
	}
	must(replace(path, "Mixed", url, mixed, &subscriptionUpdate{group: &group, schedule: Schedule{Follow: true}}))
	rows, g = list()
	if len(g) != 1 || rows[0].ID != id {
		t.Fatal("unstable refresh")
	}
	must(EditGroup(path, g[0].ID, "New"))
	must(ImportInto(path, "manual", []byte(b), g[0].ID))
	must(RemoveGroup(path, g[0].ID, true))
	rows, g = list()
	if len(g) != 0 || len(rows) != 1 || !rows[0].SourceOnly || !rows[0].Schedule.Follow || rows[0].SourceGroup != "" {
		t.Fatal("empty subscription not retained")
	}
	if _, err := Active(path); err == nil {
		t.Fatal("still active")
	}
	must(replace(path, "Mixed", url, mixed, nil))
	rows, _ = list()
	if len(rows) != 3 || rows[1].Group != "" || !rows[1].Selected {
		t.Fatal("did not repopulate")
	}
}
func TestUnavailableOnlyAndGroupOverrides(t *testing.T) {
	path := filepath.Join(t.TempDir(), "list.db")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	const url = "https://example.test"
	must(replace(path, "A", url, []byte("unknown://abc"), nil))
	if _, err := Active(path); err == nil {
		t.Fatal("unsupported selected")
	}
	group := SubscriptionGroup
	must(replace(path, "B", url, []byte(a+"\n"+b), &subscriptionUpdate{group: &group}))
	rows, g, err := ListGroups(path)
	must(err)
	if len(rows) != 3 || !rows[1].Selected {
		t.Fatal("missing initial selection")
	}
	must(Move(path, rows[2].ID, ""))
	must(RemoveGroup(path, g[0].ID, true))
	s, err := Active(path)
	must(err)
	if s.ID != rows[2].ID {
		t.Fatal("should retain moved entry and select it")
	}
	must(Remove(path, "B"))
	if _, err := Active(path); err == nil {
		t.Fatal("unsupported fallback")
	}
}
func TestSubscriptionFinalMask(t *testing.T) {
	const base = "vless://384e2db8-42b6-49ad-9a7c-542ef2d03152@test.example:443?security=tls&encryption=none&"
	const mask = fragmentFixture
	for _, transport := range []string{"tcp", "ws"} {
		link := base + "type=" + transport + "&headerType=none&allowInsecure=0&fm=" + url.QueryEscape(mask) + "#Server"
		path := filepath.Join(t.TempDir(), "edit.db")
		if err := replace(path, "feed", "https://example.test", []byte(link), nil); err != nil {
			t.Fatal(err)
		}
		rows, err := List(path)
		if err != nil || len(rows) != 1 || rows[0].Unsupported || rows[0].Issue != "" || !rows[0].FinalMask || !rows[0].Selected {
			t.Fatal("fragment chain not applied")
		}
		active, err := Active(path)
		if err != nil || active.Issue != "" || !active.hasMask() || active.Transport != transport || !identity(active).ValidForService() {
			t.Fatal("activation")
		}
	}
	for _, tc := range []struct{ opts, issue string }{
		{"type=ws&fm=bad", "mask"},
		{"type=ws&fm=" + url.QueryEscape(`{"tcp":[{"type":"fragment"}],"udp":[{"type":"noise"}]}`), "mask"},
		{"type=ws&fm=" + url.QueryEscape(`{"tcp":[{"type":"other"}]}`), "mask"},
		{"type=tcp&allowInsecure=1&fm=" + url.QueryEscape(mask), "insecure"},
		{"type=tcp&headerType=http", "parameters"},
		{"type=tcp&fm=" + url.QueryEscape(mask) + "&fm=bad", "mask"},
	} {
		rows, err := parseList([]byte(base+tc.opts), true)
		if err != nil || len(rows) != 1 || rows[0].UnsupportedKey == "" || rows[0].Issue != tc.issue {
			t.Fatal(tc.issue)
		}
	}
	if _, err := parseLink(base + "type=tcp&headerType=none"); err != nil {
		t.Fatal("explicit default should be accepted")
	}
}
