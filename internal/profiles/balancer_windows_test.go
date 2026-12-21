package profiles

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

const groupJSON = `{"remarks":"Auto","routing":{"rules":[{"balancerTag":"group"}],"balancers":[{"tag":"group","selector":["proxy-"],"strategy":{"type":"leastLoad","settings":{"baselines":["100ms"],"maxRTT":"2s","expected":1,"tolerance":2}},"fallbackTag":"blocked"}]},
"outbounds":[
{"protocol":"blackhole","tag":"blocked"},
{"protocol":"freedom","tag":"direct"},
{"protocol":"trojan","tag":"proxy-a","settings":{"servers":[{"address":"a.example","port":443,"password":"demo"}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"fingerprint":"qq","serverName":"a.example"}}},
{"protocol":"vless","tag":"proxy-b","settings":{"vnext":[{"address":"b.example","port":443,"users":[{"id":"384e2db8-42b6-49ad-9a7c-542ef2d03152","encryption":"none"}]}]},"streamSettings":{"network":"grpc","security":"tls","tlsSettings":{"serverName":"b.example"},"grpcSettings":{"mode":false,"serviceName":"test"}}}
]}`

func TestStructuredPool(t *testing.T) {
	rows, err := Parse([]byte(groupJSON))
	if err != nil || len(rows) != 1 || len(rows[0].Candidates()) != 2 || rows[0].Pool.Tolerance != 1 {
		t.Fatal("pool import", err)
	}
	for _, bad := range []string{
		strings.Replace(groupJSON, "blocked", "direct", 1),
		strings.Replace(groupJSON, "leastLoad", "other", 1),
		strings.Replace(groupJSON, "qq", "invalid", 1),
		strings.Replace(groupJSON, `"mode":false`, `"mode":false,"arbitrary":1`, 1),
		strings.Replace(groupJSON, `"network":"tcp"`, `"network":"tcp","sockopt":{"dialerProxy":"direct"}`, 1),
	} {
		if _, e := Parse([]byte(bad)); e == nil {
			t.Fatal("accepted unsafe or unsupported pool")
		}
	}
	s := identity(rows[0])
	s.Pool.Members[0].Password = ""
	if s.ValidForService() {
		t.Fatal("invalid nested service member")
	}
}
func TestPoolUpdateAndEdit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	const primary = "trojan://demo@123:443#Auto\ntrojan://demo@321:443#Repair\nvmess://demo#Unknown"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") == "application/json" {
			w.Write([]byte("[" + groupJSON + "," + strings.Replace(groupJSON, "Auto", "More", 1) + "]"))
			return
		}
		w.Write([]byte(primary))
	}))
	defer srv.Close()
	if e := replace(path, "feed", srv.URL, []byte(primary), nil); e != nil {
		t.Fatal(e)
	}
	old, _ := List(path)
	if e := refresh(t.Context(), path, "feed", srv.Client()); e != nil {
		t.Fatal(e)
	}
	rows, e := List(path)
	if e != nil || len(rows) != 4 || !rows[0].Selected || rows[0].ID != old[0].ID || len(rows[0].Endpoints) != 2 || len(rows[3].Endpoints) != 2 {
		t.Fatal("missing or reordered groups", e)
	}
	raw, _ := json.Marshal(rows)
	if strings.Contains(string(raw), "demo") {
		t.Fatal("credential in catalog view")
	}
	id := rows[0].ID
	f, e := MemberFields(path, id, 1)
	if e != nil || f.User != "" || f.Transport != "grpc" {
		t.Fatal("bad member view")
	}
	reload, undo, e := EditConnection(path, Edit{ID: id, Member: 1, Label: "Edited", Host: "changed.example", Port: 443, Fields: &f})
	if e != nil || !reload || undo == nil {
		t.Fatal("edit pool", e)
	}
	s, e := Active(path)
	if e != nil || s.Pool.Members[1].Host != "changed.example" || s.Pool.Members[0].Host != "a.example" || !identity(s).ValidForService() {
		t.Fatal("bad edited pool")
	}
	if e = undo(); e != nil {
		t.Fatal(e)
	}
	for _, r := range rows[1:3] {
		if _, e = Lookup(path, []string{r.ID}); e == nil || Select(path, r.ID) == nil {
			t.Fatal("unavailable row usable")
		}
		f, e := FieldsForEdit(path, r.ID)
		if e != nil || !f.HasDraft || f.Password != "" {
			t.Fatal("bad repair projection")
		}
		edit := Edit{ID: r.ID, Label: r.Label, Host: f.Host, Port: f.Port, Fields: &f}
		if r.Issue == "placeholder" {
			if f.RawOnly || EditIssue(edit) != "host" {
				t.Fatal("no field error")
			}
			pass, e := RevealForEdit(path, r.ID, 0, "Password")
			if e != nil || pass != "demo" {
				t.Fatal("password reveal")
			}
			edit.Host = "fixed.example"
		} else {
			link, e := RevealForEdit(path, r.ID, 0, "Draft")
			if e != nil || !f.RawOnly || !strings.HasPrefix(link, "vmess://") {
				t.Fatal("missing draft")
			}
			edit.Replacement = "socks5://fixed.example:1080"
		}
		if EditIssue(edit) != "" {
			t.Fatal("repair rejected")
		}
		if _, _, e := EditConnection(path, edit); e != nil {
			t.Fatal(e)
		}
		if _, e := Lookup(path, []string{r.ID}); e != nil {
			t.Fatal("repair did not enable row")
		}
	}
	if e = refresh(t.Context(), path, "feed", srv.Client()); e != nil {
		t.Fatal(e)
	}
	rows, _ = List(path)
	if !rows[1].Unsupported || !rows[2].Unsupported || rows[0].ID != id {
		t.Fatal("refresh did not restore feed")
	}
}
func TestXrayExtraAndQUIC(t *testing.T) {
	for _, line := range []string{
		transportPeer + "xhttp&extra=" + url.QueryEscape(`{"xPaddingBytes":"10-20","scMaxEachPostBytes":100000,"xmux":{"maxConcurrency":"3-5"}}`),
		"hy2://demo@server.example?fm=" + url.QueryEscape(`{"quicParams":{"congestion":"bbr","maxIdleTimeout":30}}`),
	} {
		path := filepath.Join(t.TempDir(), "test.db")
		if e := Import(path, "manual", []byte(line)); e != nil {
			t.Fatal(e)
		}
		s, _ := Active(path)
		f, e := FieldsForEdit(path, s.ID)
		if e != nil || f.Extra == "" && f.QUIC == "" {
			t.Fatal("missing options")
		}
		edit := Edit{ID: s.ID, Label: s.Label, Host: s.Host, Port: s.Port, Fields: &f}
		if reload, _, err := EditConnection(path, edit); err != nil || reload {
			t.Fatal("options changed on edit", err)
		}
	}
	for _, raw := range []string{`{"quicParams":{"unknown":true}}`, `{"quicParams":{"maxIdleTimeout":700}}`, `{"quicParams":{},"udp":[]}`} {
		if _, e := parseQUIC(raw); e == nil {
			t.Fatal("unsupported mask")
		}
	}
	for _, raw := range []string{`{"downloadSettings":{}}`, `{"xPaddingBytes":"10-2"}`, `{"headers":{"Authorization":"demo"}}`} {
		if _, e := parseExtra(raw); e == nil {
			t.Fatal("unsupported extra")
		}
	}
}

func TestStructuredOrder(t *testing.T) {
	rows := []Server{{Label: "Intro"}, {Label: "Reserve", Issue: "placeholder"}, {Label: "Trojan"}, {Label: "VPN", Issue: "placeholder"}, {Label: "Normal"}, {Label: "URI only"}}
	companion := "[" + strings.Join([]string{`{"remarks":"Reserve"}`, `{"remarks":"Trojan"}`, groupJSON, strings.Replace(groupJSON, "Auto", "More", 1), `{"remarks":"VPN"}`, `{"remarks":"Normal"}`}, ",") + "]"
	got := mergePools(rows, []byte(companion))
	var labels []string
	for _, s := range got {
		labels = append(labels, s.Label)
	}
	if strings.Join(labels, ",") != "Intro,Reserve,Trojan,Auto,More,VPN,Normal,URI only" {
		t.Fatal(labels)
	}
}
