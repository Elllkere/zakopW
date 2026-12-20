package profiles

import "testing"

func TestServiceProfileValidation(t *testing.T) {
	for i, link := range []string{
		"socks5://example.local:1080",
		"socks5://user:pass%23word@203.0.113.1:1080",
		"ss://aes-128-gcm:secret@example.test:443",
		"trojan://pass%2Bword@example.test:8443?type=ws&path=%2Fservice&host=example.test",
		"hy2://foo:bar@example.test?obfs=salamander&obfs-password=test",
		"vless://384e2db8-42b6-49ad-9a7c-542ef2d03152@203.0.113.2:443?security=reality&type=tcp&encryption=none&pbk=2IOY-NzfrPlFFaTb6ghMOCHxpQcRuoBxp1f-TA5nXwg&sid=1234&spx=%2Fprobe&fp=chrome&sni=host.test",
	} {
		server, e := parseLink(link)
		if e != nil || !identity(server).ValidForService() {
			t.Fatal("supported profile rejected", i)
		}
		server = identity(server)
		server.Scheme = "block"
		if server.ValidForService() {
			t.Fatal("unrecognized outbound accepted")
		}
	}
}
