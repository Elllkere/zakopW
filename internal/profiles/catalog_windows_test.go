package profiles

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

const a = "socks5://10.77.0.2:1080#Alpha"
const b = "socks5://alice:do-not-print-me@203.0.113.2:1080#Beta"

func TestCatalog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "профили.db")
	encoded := base64.RawURLEncoding.EncodeToString([]byte(a + "\n" + b + "\n" + a))
	if err := Import(path, "main", []byte(encoded)); err != nil {
		t.Fatal(err)
	}
	items, e := List(path)
	if e != nil || len(items) != 2 || !items[0].Selected || items[1].Selected {
		t.Fatal(items, e)
	}
	id := items[1].ID
	if e = Select(path, id); e != nil {
		t.Fatal(e)
	}
	if e = Import(path, "main", []byte(strings.Replace(b, "Beta", "Renamed", 1))); e != nil {
		t.Fatal(e)
	}
	if e = Import(path, "second", []byte(a)); e != nil {
		t.Fatal(e)
	}
	for _, err := range []error{Import(path, "main", []byte(a)), Import(path, "main", []byte(a+"\ninvalid")), Select(path, "bad")} {
		if err == nil {
			t.Fatal("accepted invalid change")
		}
	}
	s, e := Active(path)
	if e != nil || s.ID != id || s.Label != "Renamed" || s.Password != "do-not-print-me" {
		t.Fatal("lost selection or credentials", e)
	}
	disk, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	listed, _ := json.Marshal(items)
	for _, secret := range []string{"do-not-print-me", "alice"} {
		if bytes.Contains(disk, []byte(secret)) || bytes.Contains(listed, []byte(secret)) {
			t.Fatal("exposed credential")
		}
	}
	if e = Select(path, "none"); e != nil {
		t.Fatal(e)
	}
	if e = Remove(path, "main"); e != nil {
		t.Fatal(e)
	}
	if _, e = Active(path); e == nil {
		t.Fatal("unexpected fallback")
	}
}

func TestRemoveSelectedSource(t *testing.T) {
	path := filepath.Join(t.TempDir(), "catalog.db")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(replace(path, "first", "https://example.test", []byte(a+"\n"+b), nil))
	must(Import(path, "z", []byte(a)))
	must(Import(path, "second", []byte(b)))
	before, err := List(path)
	must(err)
	for _, test := range []struct{ remove, want string }{
		{"first", before[2].ID}, {"second", before[3].ID}, {"z", ""},
	} {
		must(Remove(path, test.remove))
		c, err := read(path)
		must(err)
		if c.selected != test.want {
			t.Fatal("wrong selection after", test.remove)
		}
	}
}

func TestRefresh(t *testing.T) {
	var body atomic.Value
	body.Store(a + "\n" + b)
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "token=private-value" {
			http.Error(w, "bad token", 403)
			return
		}
		fmt.Fprint(w, body.Load().(string))
	}))
	defer ts.Close()
	path := filepath.Join(t.TempDir(), "test.db")
	address := ts.URL + "/sub?token=private-value"
	client := subscriptionClient()
	client.Transport = ts.Client().Transport
	ctx := context.Background()
	raw, err := fetch(ctx, client, address)
	if err != nil {
		t.Fatal(err)
	}
	if err = replace(path, "subscription", address, raw, nil); err != nil {
		t.Fatal(err)
	}
	first, err := Active(path)
	if err != nil {
		t.Fatal(err)
	}
	body.Store(b + "\n" + a)
	if err = refresh(ctx, path, "subscription", client); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{b, "not a valid link", "", "<html>not a subscription</html>"} {
		body.Store(bad)
		e := refresh(ctx, path, "subscription", client)
		if e == nil || strings.Contains(e.Error(), "private-value") {
			t.Fatal("failed refresh not isolated")
		}
		if bad != b && !errors.Is(e, ErrSubscriptionFormat) {
			t.Fatal("missing invalid subscription classification")
		}
	}
	body.Store(a + "\n" + "vless://private-value@invalid:443")
	if err = refresh(ctx, path, "subscription", client); err != nil {
		t.Fatal(err)
	}
	rows, err := List(path)
	if err != nil || len(rows) != 2 || !rows[1].Unsupported || rows[1].Host != "" {
		t.Fatal("unavailable entry not isolated")
	}
	s, err := Active(path)
	if err != nil || s != first {
		t.Fatal("active changed", err)
	}
	disk, err := os.ReadFile(path)
	if err != nil || bytes.Contains(disk, []byte("private-value")) {
		t.Fatal("subscription URL not protected")
	}
	if _, err = fetch(ctx, client, "http://example.test/"); err == nil {
		t.Fatal("plain HTTP")
	}
}

func TestUnsupportedLinks(t *testing.T) {
	for _, link := range []string{"socks5://127.0.0.1:1080", "socks5://a:b@x.test:1080?foo=1", "trojan://pwd@x.test:443?allowInsecure=1", "socks5://x.test:0", "vless://not-a-uuid@x.test:443", "ss://x.test:443", "trojan://pw@x.test:443?type=grpc", "socks5://x.test:1080#bad%0dline"} {
		if _, err := Parse([]byte(link)); err == nil {
			t.Fatal("accepted", link)
		}
	}
}

func TestCoreFormats(t *testing.T) {
	const id = "384e2db8-42b6-49ad-9a7c-542ef2d03152"
	const host = "@203.0.113.2:443"
	ss := base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:some-secret"))
	for _, link := range []string{a, b, "ss://" + ss + host, "trojan://some%3Asecret" + host + "?sni=host.test", "vless://" + id + host + "?type=ws&path=%2Fws&security=tls&sni=ws.test&host=ws.test", "vless://" + id + host + "?security=reality&flow=xtls-rprx-vision&pbk=2IOY-NzfrPlFFaTb6ghMOCHxpQcRuoBxp1f-TA5nXwg&sid=1234&sni=host.test",
		"hy2://user:pass@host.test", "hysteria2://demo" + host + "?security=tls&sni=host.test&alpn=h3&fp=chrome&obfs=salamander&obfs-password=test-secret"} {
		s, err := parseLink(link)
		if err != nil {
			t.Fatal(err)
		}
		ep := netip.MustParseAddrPort("203.0.113.2:443")
		data, _ := json.Marshal(map[string]any{"outbounds": []any{s.DesktopOutbound(ep)}})
		if exe := os.Getenv("ZAKOPW_XRAY_VALIDATE"); exe != "" {
			cmd := exec.Command(exe, "run", "-test", "-config", "stdin:", "-format", "json")
			cmd.Dir = filepath.Dir(exe)
			data = bytes.ReplaceAll(data, []byte(`C:\\Lab\\roots.pem`), []byte("roots.pem"))
			cmd.Stdin = bytes.NewReader(data)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%s: %v %s", s.Scheme, err, out)
			}
		}
	}
}
