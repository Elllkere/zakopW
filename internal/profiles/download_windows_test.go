package profiles

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

const splitExtra = `{"downloadSettings":{"address":"203.0.113.8","port":8443,"network":"xhttp","security":"tls","tlsSettings":{"serverName":"down.example","alpn":["h2","http/1.1"]},"xhttpSettings":{"host":"down.example","path":"/down","extra":{"xPaddingBytes":"80-120"}}}}`

func TestSplitChannel(t *testing.T) {
	link := func(extra string) string {
		return transportPeer + "xhttp&mode=stream-up&extra=" + url.QueryEscape(extra)
	}
	line := link(splitExtra)
	path := filepath.Join(t.TempDir(), "split.db")
	if e := Import(path, "Demo", []byte(line)); e != nil {
		t.Fatal(e)
	}
	rows, e := List(path)
	if e != nil || len(rows) != 1 {
		t.Fatal(e)
	}
	f, e := FieldsForEdit(path, rows[0].ID)
	if e != nil || !strings.Contains(f.Extra, "downloadSettings") {
		t.Fatal("editor lost split channel", e)
	}
	list, e := Lookup(path, []string{rows[0].ID})
	if e != nil {
		t.Fatal(e)
	}
	s, ep, down, e := list[0].Pin(t.Context())
	if e != nil || ep.Port() != 443 || down.Port() != 8443 || down.Addr() != ep.Addr() || !identity(s).ValidForService() {
		t.Fatal("bad download endpoint", e)
	}
	raw, _ := json.Marshal(s.DesktopOutbound(ep))
	if !strings.Contains(string(raw), "down.example") || !strings.Contains(string(raw), "80-120") {
		t.Fatal("missing nested settings")
	}
	reality := `{"downloadSettings":{"address":"203.0.113.8","port":8443,"network":"xhttp","security":"reality","realitySettings":{"serverName":"down.example","publicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},"xhttpSettings":{"path":"/down"}}}`
	if v, e := Parse([]byte(link(reality))); e != nil || !identity(v[0]).ValidForService() {
		t.Fatal("reality downlink", e)
	}
	for _, bad := range []string{
		strings.Replace(line, "stream-up", "stream-one", 1),
		link(strings.Replace(splitExtra, "203.0.113.8", "127.0.0.1", 1)),
		link(strings.Replace(splitExtra, "8443", "0", 1)),
		link(strings.Replace(splitExtra, `"xhttp"`, `"tcp"`, 1)),
		link(strings.Replace(splitExtra, `"alpn":`, `"allowInsecure":true,"alpn":`, 1)),
		link(strings.Replace(splitExtra, `"port":`, `"sockopt":{"dialerProxy":"direct"},"port":`, 1)),
		link(strings.Replace(splitExtra, `"xPaddingBytes":"80-120"`, `"downloadSettings":{}`, 1)),
	} {
		if _, e := Parse([]byte(bad)); e == nil {
			t.Fatal("unsafe download settings accepted")
		}
	}
}

func TestPoolObservatory(t *testing.T) {
	const probes = `"burstObservatory":{"pingConfig":{"destination":"http://www.gstatic.com/generate_204","connectivity":"https://www.google.com/generate_204","interval":"10m","timeout":"10s","sampling":2,"httpMethod":"HEAD"}},`
	group := strings.Replace(groupJSON, `"routing":`, probes+`"routing":`, 1)
	group = strings.Replace(group, `"network":"grpc"`, `"network":"xhttp"`, 1)
	group = strings.Replace(group, `"grpcSettings":{"mode":false,"serviceName":"test"}`, `"xhttpSettings":{"path":"/up","extra":`+splitExtra+`}`, 1)
	rows, e := Parse([]byte(group))
	if e != nil || len(rows) != 1 || !identity(rows[0]).ValidForService() {
		t.Fatal("pool import", e)
	}
	p := rows[0].Pool
	if p.Members[1].Extra.Download.Port != 8443 || p.Ping.Interval != "10m" || p.Ping.HTTPMethod != "HEAD" || p.Ping.Connectivity == "" || p.Ping.Sampling != 2 {
		t.Fatal("lost settings")
	}
	for _, bad := range []string{"http://127.0.0.1/generate_204", "https://www.google.com/generate_204?x=1", "https://www.google.com@invalid.example/generate_204", "file:///local"} {
		if _, e := Parse([]byte(strings.Replace(group, p.Ping.Connectivity, bad, 1))); e == nil {
			t.Fatal("unsafe target accepted")
		}
	}
	for _, bad := range []string{strings.Replace(group, "10m", "1s", 1), strings.Replace(group, "10s", "10h", 1), strings.Replace(group, "HEAD", "POST", 1), strings.Replace(group, `"sampling":2`, `"sampling":9999`, 1)} {
		if _, e := Parse([]byte(bad)); e == nil {
			t.Fatal("bad probe settings accepted")
		}
	}
	p.Ping.Connectivity = "https://localhost/"
	if identity(rows[0]).ValidForService() {
		t.Fatal("service accepted arbitrary connectivity probe")
	}
}
func TestLargeGroup(t *testing.T) {
	var c feedConfig
	if e := json.Unmarshal([]byte(groupJSON), &c); e != nil {
		t.Fatal(e)
	}
	sample := string(c.Outbounds[2])
	c.Outbounds = c.Outbounds[:2]
	for i := range MaxMembers + 1 {
		c.Outbounds = append(c.Outbounds, json.RawMessage(strings.Replace(sample, "proxy-a", fmt.Sprintf("proxy-%d", i), 1)))
		if i == 99 || i == MaxMembers-1 || i == MaxMembers {
			p, ok := c.balance()
			if ok != (i < MaxMembers) || ok && len(p.Members) != i+1 {
				t.Fatal("member limit", i+1)
			}
		}
	}
}
