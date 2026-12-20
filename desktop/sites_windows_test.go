package main

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestSessionMarker(t *testing.T) {
	dir := t.TempDir()
	a := App{root: dir}
	if a.resumeSession() {
		t.Fatal("new profile")
	}
	if err := a.rememberSession(true); err != nil {
		t.Fatal(err)
	}
	b := App{root: dir}
	if !b.resumeSession() {
		t.Fatal("lost after restart")
	}
	if b.rememberSession(false) != nil || a.resumeSession() {
		t.Fatal("explicit disconnect")
	}
	if os.WriteFile(filepath.Join(dir, "resume.session"), []byte("broken"), 0600) != nil || b.resumeSession() {
		t.Fatal("invalid marker")
	}
}
func TestCustomTestURL(t *testing.T) {
	for _, bad := range []string{"http://example.org", "https://user@site.org", "https://example.org:9443", "https://localhost", "https://router.local/", "https://example.org/?token=test", "https://example.org/#x", "https://127.0.0.1/", "https://[::1]/", "https://bad-.name/", "https://example.org\\@test.net/"} {
		if _, ok := customSite(bad); ok {
			t.Fatal(bad)
		}
	}
	for _, bad := range []string{"127.0.0.1:443", "10.0.0.2:443", "192.168.10.1:443", "[::1]:443", "[::ffff:127.0.0.1]:443", "[fe80::1]:443", "100.65.0.7:443", "169.254.169.254:443", "[fc00::1]:443", "8.8.8.8:80"} {
		if publicTestAddress(bad) {
			t.Fatal(bad)
		}
	}
	for _, good := range []string{"192.0.2.1:443", "198.18.1.1:443", "8.8.8.8:443", "[2606:4700:4700::1111]:443"} {
		if !publicTestAddress(good) {
			t.Fatal(good)
		}
	}
	target, ok := customSite("https://Example.org/path%20here")
	if !ok || target.host != "example.org" || target.path != "/path%20here" || target.trace {
		t.Fatal("custom target")
	}
}
func TestSiteChecks(t *testing.T) {
	for _, tc := range []struct {
		code       int
		data, want string
	}{
		{200, "<title>Just a moment...</title>", "restricted"},
		{200, "page", "ok"}, {200, "", "failed"}, {301, "", "redirect"}, {401, "denied", "restricted"},
		{403, "denied", "restricted"}, {451, "", "restricted"}, {429, "", "limited"}, {503, "no", "failed"},
	} {
		if got := siteState(tc.code, []byte(tc.data)); got != tc.want {
			t.Fatal(got)
		}
	}
	if siteRegion("youtube", []byte(`{"GL": "GB"}`)) != "GB" || siteRegion("github", []byte(`{"GL":"US"}`)) != "" {
		t.Fatal("region")
	}
	if _, ok := traceCountryFor([]byte("h=discord.com\nip=192.0.2.1\nvisit_scheme=https\nloc=DE"), "chatgpt.com"); ok {
		t.Fatal("wrong trace host")
	}
	for ip, want := range map[string]string{"172.31.254.1": "tun", "fd73:616b:6f70::1": "tun", "192.0.2.1": "outside"} {
		if sitePath(&net.TCPAddr{IP: net.ParseIP(ip)}) != want {
			t.Fatal(ip)
		}
	}
	a := App{}
	if a.CheckSite("https://example.com").State != "failed" {
		t.Fatal("arbitrary address")
	}
}
