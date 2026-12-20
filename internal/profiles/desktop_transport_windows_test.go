package profiles

import (
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

const transportPeer = "vless://384e2db8-42b6-49ad-9a7c-542ef2d03152@203.0.113.8:443?security=tls&type="

func TestDesktopProtocolRefresh(t *testing.T) {
	f := Formats{}
	path := filepath.Join(t.TempDir(), "mixed.db")
	links := []string{
		transportPeer + "grpc&serviceName=test",
		"hy2://demo:pass@203.0.113.8:443?obfs=salamander&obfs-password=test&sni=example.org",
		"ss://aes-256-gcm:demo@203.0.113.8:443",
		"socks5://trial:demo@203.0.113.8:1080",
		"trojan://demo@203.0.113.8:443?type=ws&path=%2Fa&sni=example.org",
		"hy2://demo@203.0.113.8:443?insecure=1",
	}
	refresh := func() {
		if err := f.replace(path, "Trial", "https://example.test", []byte(strings.Join(links, "\n")), &subscriptionUpdate{}); err != nil {
			t.Fatal(err)
		}
	}
	refresh()
	rows, err := List(path)
	if err != nil || len(rows) != len(links) || !rows[5].Unsupported {
		t.Fatal("mixed catalog")
	}
	for i, row := range rows[:5] {
		if row.Unsupported || Select(path, row.ID) != nil {
			t.Fatal("selection", i)
		}
		before, err := Active(path)
		if err != nil || !identity(before).ValidForService() {
			t.Fatal("invalid activation", i)
		}
		reload, _, err := f.EditConnection(path, Edit{ID: row.ID, Replacement: links[(i+1)%5] + "#edited"})
		if err != ErrDuplicate || reload {
			t.Fatal("duplicate replacement", i)
		}
		reload, _, err = f.EditConnection(path, Edit{ID: row.ID, Replacement: strings.Replace(links[(i+1)%5], "203.0.113.8", "203.0.113.9", 1)})
		if err != nil || !reload {
			t.Fatal("switch", i, err)
		}
		refresh()
		if after, err := Active(path); err != nil || after != before {
			t.Fatal("failed to restore", i)
		}
	}
}

const fragmentFixture = `{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","lengths":["10-20",16],"delays":["0-1"],"maxSplit":3}},{"type":"fragment","settings":{"packets":"2-3","length":24,"delay":0}}]}`

func TestDesktopTransportCatalog(t *testing.T) {
	f := Formats{}
	ep := netip.MustParseAddrPort("203.0.113.8:443")
	mask := "&fm=" + url.QueryEscape(fragmentFixture)
	a := transportPeer + "splithttp&path=%2Fedge&mode=stream-one&host=test.example"
	b := transportPeer + "grpc&serviceName=Hello&mode=multi&authority=test.example"
	c := transportPeer + "tcp" + mask
	data := []byte(strings.Join([]string{a, b, c, transportPeer + "tcp", transportPeer + "tcp&fm=" + base64.RawURLEncoding.EncodeToString([]byte(fragmentFixture))}, "\n"))
	manual, e := f.Parse(data)
	if e != nil || len(manual) != 4 {
		t.Fatal("manual import or mask identity", e)
	}
	if rows, e := Parse(data); e != nil || len(rows) != len(manual) {
		t.Fatal("default parser must accept Xray transports")
	}
	path := filepath.Join(t.TempDir(), "catalog.db")
	refresh := func() {
		if err := f.replace(path, "Trial", "https://example.test", []byte(base64.StdEncoding.EncodeToString(data)), &subscriptionUpdate{}); err != nil {
			t.Fatal(err)
		}
	}
	refresh()
	rows, e := List(path)
	if e != nil || len(rows) != 4 || rows[0].Transport != "xhttp" || rows[1].Transport != "grpc" || !rows[2].FinalMask || rows[3].FinalMask {
		t.Fatal("public catalog")
	}
	raw, _ := json.Marshal(rows)
	if strings.Contains(string(raw), "tlshello") || strings.Contains(string(raw), "Hello") || strings.Contains(string(raw), "/edge") {
		t.Fatal("private settings in list")
	}
	for i, row := range rows {
		if err := Select(path, row.ID); err != nil {
			t.Fatal(err)
		}
		s, err := Active(path)
		if err != nil || identity(s) != identity(manual[i]) || !identity(s).ValidForService() {
			t.Fatal("lost typed profile", i)
		}
		stream := s.DesktopOutbound(ep)["streamSettings"].(map[string]any)
		if stream["network"] != row.Transport {
			t.Fatal("network")
		}
		switch i {
		case 0:
			x := stream["xhttpSettings"].(map[string]any)
			if x["mode"] != "stream-one" || x["host"] != "test.example" || x["path"] != "/edge" {
				t.Fatal("xhttp")
			}
		case 1:
			g := stream["grpcSettings"].(map[string]any)
			if g["multiMode"] != true || g["serviceName"] != "Hello" || g["authority"] != "test.example" {
				t.Fatal("grpc")
			}
		case 2:
			m, err := parseFragments(stream["finalmask"].(json.RawMessage))
			if err != nil || m[0].Lengths != "10-20,16" || m[1].Lengths != "24" || m[0].MaxSplit != "3" {
				t.Fatal("fragment chain")
			}
		}
		reload, _, err := f.EditConnection(path, Edit{ID: s.ID, Replacement: transportPeer + "ws&path=%2Ftest" + mask})
		if !reload || err != nil {
			t.Fatal("replacement", err)
		}
		refresh()
		after, err := Active(path)
		if err != nil || after != s {
			t.Fatal("failed to restore selection")
		}
	}
}

func TestDesktopTransportRejectsLoss(t *testing.T) {
	f := Formats{}
	for _, opts := range []string{"xhttp&mode=broken", "xhttp&path=relative", "grpc&authority=x%0ay", "grpc&mode=multi&flow=xtls-rprx-vision", "xhttp&extra=x", "grpc&serviceName=a&serviceName=b", "tcp&fm=" + url.QueryEscape(`{"tcp":[{"type":"fragment","settings":{"length":0}}]}`)} {
		if _, err := f.Parse([]byte(transportPeer + opts)); err == nil {
			t.Fatal("invalid options accepted")
		}
	}
	for _, bad := range []string{`"length":1,"length":2`, `"length":1,"script":"x"`, `"length":1,"delay":-1`, `"length":"5-2"`, `"length":2,"lengths":[3]`, `"length":2,"delays":[1001]`} {
		line := transportPeer + "tcp&fm=" + url.QueryEscape(`{"tcp":[{"type":"fragment","settings":{`+bad+`}}]}`)
		rows, e := f.parseList([]byte(line), true)
		if e != nil || len(rows) != 1 || rows[0].UnsupportedKey == "" || rows[0].Issue != "mask" {
			t.Fatal("mask silently removed", bad)
		}
	}
	s, e := f.parse(transportPeer + "tcp")
	if e != nil {
		t.Fatal(e)
	}
	s = identity(s)
	s.Fragments[0].Lengths = "0"
	if s.ValidForService() || s.DesktopOutbound(netip.AddrPort{}) != nil {
		t.Fatal("invalid fragment admitted")
	}
	s.Fragments = fragments{}
	s.Authority = "hidden.example"
	if s.ValidForService() {
		t.Fatal("transport mismatch")
	}
}

func TestDesktopTransportModes(t *testing.T) {
	f := Formats{}
	for _, network := range []string{"xhttp", "grpc"} {
		modes := []string{"", "auto", "packet-up", "stream-up", "stream-one"}
		if network == "grpc" {
			modes = []string{"", "gun", "multi"}
		}
		for _, mode := range modes {
			link := transportPeer + network + "&mode=" + mode + "&fm=" + url.QueryEscape(fragmentFixture)
			s, err := f.parse(link)
			if err != nil || !identity(s).ValidForService() {
				t.Fatalf("%s %q failed round trip", network, mode)
			}
			stream := s.DesktopOutbound(netip.MustParseAddrPort("203.0.113.8:443"))["streamSettings"].(map[string]any)
			options := stream[network+"Settings"].(map[string]any)
			if stream["finalmask"] == nil || (network == "xhttp" && options["mode"] != mode) || (network == "grpc" && options["multiMode"] != (mode == "multi")) {
				t.Fatal("lost transport setting", network, mode)
			}
		}
	}
}
