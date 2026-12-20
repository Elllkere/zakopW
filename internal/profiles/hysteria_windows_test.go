package profiles

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMixedSubscriptionRefresh(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mixed.db")
	body := hybridHY + "\n" + hybridVL
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(base64.StdEncoding.EncodeToString([]byte(body))))
	}))
	defer ts.Close()
	if err := replace(path, "mixed", ts.URL, []byte(hybridVL+"\n"+hybridHY), nil); err != nil {
		t.Fatal(err)
	}
	entries, e := List(path)
	if e != nil || len(entries) != 2 || !entries[1].Subscription {
		t.Fatal("mixed subscription missing")
	}
	id := entries[1].ID
	if e = Select(path, id); e != nil {
		t.Fatal(e)
	}
	if e = refresh(context.Background(), path, "mixed", ts.Client()); e != nil {
		t.Fatal(e)
	}
	s, e := Active(path)
	if e != nil || s.ID != id || s.Scheme != "hysteria2" {
		t.Fatal("lost selection after refresh")
	}
}

const hybridHY = "hysteria2://pass%40word@example.test:443/?security=tls&sni=cdn.test&alpn=h3&fp=chrome&obfs=salamander&obfs-password=private%2Btest#name"
const hybridVL = "vless://384e2db8-42b6-49ad-9a7c-542ef2d03152@203.0.113.2:443?security=reality&type=tcp&encryption=none&pbk=2IOY-NzfrPlFFaTb6ghMOCHxpQcRuoBxp1f-TA5nXwg&sid=1234&fp=chrome&sni=host.test"

func TestHysteria2(t *testing.T) {
	s, e := parseLink(hybridHY)
	if e != nil || s.Password != "pass@word" || s.User != "" || s.ObfsPassword != "private+test" || s.Fingerprint != "chrome" {
		t.Fatal("failed to decode link")
	}
	ep := netip.MustParseAddrPort("203.0.113.2:443")
	type obj = map[string]any
	out := s.DesktopOutbound(ep)
	stream := out["streamSettings"].(obj)
	tls := stream["tlsSettings"].(obj)
	obfs := stream["finalmask"].(obj)["udp"].([]obj)[0]
	if out["protocol"] != "hysteria" || stream["hysteriaSettings"].(obj)["auth"] != s.Password || tls["allowInsecure"] == true || tls["serverName"] != "cdn.test" || obfs["type"] != "salamander" || obfs["settings"].(obj)["password"] != s.ObfsPassword {
		t.Fatal("wrong outbound")
	}
	alt, e := parseLink("hy2://alice:pass%3Aword@host.test/?insecure=0")
	if e != nil || alt.Scheme != "hysteria2" || alt.Password != "alice:pass:word" || alt.Port != 443 || alt.SNI != "host.test" || alt.DesktopOutbound(ep)["streamSettings"].(obj)["finalmask"] != nil {
		t.Fatal("userpass or port")
	}
	for _, q := range []string{"obfs=salamander", "obfs-password=only", "obfs=custom&obfs-password=test", "insecure=1", "allowInsecure=true", "security=none", "alpn=h2", "sni=x.test&sni=y.test", "unknown=1", "obfs=salamander&obfs-password=%00", "pinSHA256=invalid"} {
		if _, e := parseLink("hy2://key@host.test?" + q); e == nil {
			t.Fatal("unsupported link accepted", q)
		}
	}
}

func TestHysteriaPair(t *testing.T) {
	alias := strings.Replace(strings.Replace(hybridHY, "hysteria2:", "hy2:", 1), "#name", "#new", 1)
	other := strings.Replace(alias, "private", "other", 1)
	if _, _, e := matchPair([]byte(hybridVL+"\n"+other), hybridVL, hybridHY); e == nil {
		t.Fatal("different password accepted")
	}
	encoded := base64.RawURLEncoding.EncodeToString([]byte(other + "\n" + alias + "\n" + hybridVL))
	v, h, e := matchPair([]byte(encoded), hybridVL, hybridHY)
	if e != nil || v != hybridVL || h != alias {
		t.Fatal("pair mismatch")
	}
	path := filepath.Join(t.TempDir(), "servers.db")
	if e = Import(path, "pair", []byte(v+"\n"+h+"\n"+hybridHY)); e != nil {
		t.Fatal(e)
	}
	entries, e := List(path)
	if e != nil || len(entries) != 2 || entries[1].Scheme != "hysteria2" {
		t.Fatal("catalog mismatch")
	}
	for _, i := range []int{1, 0, 1} {
		if e = Select(path, entries[i].ID); e != nil {
			t.Fatal(e)
		}
		s, err := Active(path)
		if err != nil || s.Scheme != entries[i].Scheme || i == 1 && s.ObfsPassword != "private+test" {
			t.Fatal("selection mismatch")
		}
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	visible, _ := json.Marshal(entries)
	for _, key := range []string{"pass@word", "private+test"} {
		if bytes.Contains(raw, []byte(key)) || bytes.Contains(visible, []byte(key)) {
			t.Fatal("plaintext password")
		}
	}
}
