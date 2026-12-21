package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSiteRegionSources(t *testing.T) {
	for _, tc := range []struct{ id, body, want string }{
		{"youtube", `{"GL":"IN","countryCode":"US"}`, "IN"},
		{"youtube", `{"country_code":"GB"}`, "GB"},
		{"youtube", `<span id="country-code"> DE </span>`, "DE"},
		{"gemini", `,2,1,200,"RUS",`, "RU"},
		{"gemini", `,2,1,200,"ZZZ",`, ""},
		{"spotify", `{"countryCode":"in"}`, "IN"},
		{"spotify", `[{"countryCode":"DE"},{"countryCode":"IN"}]`, ""},
		{"netflix", `{"requestCountry":"gb"}`, "GB"},
		{"github", `{"countryCode":"IN"}`, ""},
	} {
		if got := siteRegion(tc.id, []byte(tc.body)); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.id, got, tc.want)
		}
	}
}

func TestVisitorCountry(t *testing.T) {
	for _, tc := range []struct{ header, value, body, want string }{
		{"CF-IPCountry", " de ", "", "DE"},
		{"CloudFront-Viewer-Country", "GB", "", "GB"},
		{"X-Vercel-IP-Country", "IN", "", "IN"},
		{"CF-IPCountry", "XX", "", ""},
		{"CF-IPCountry", "T1", "", ""},
		{"CF-Ray", "123-FRA", "", ""},
		{"Content-Language", "en-US", "", ""},
		{"Content-Type", "text/html", `{"visitorCountry":"DE"}`, ""},
		{"Content-Type", "application/json; charset=utf-8", `{"visitor_country_code":"NL"}`, "NL"},
		{"Content-Type", "application/json", `{"clientCountry":"AU"}`, "AU"},
		{"Content-Type", "application/json", `{"ip":"192.0.2.1","country_code":"BR"}`, "BR"},
		{"Content-Type", "application/json", `{"countryCode":"US","profile":{"visitorCountry":"DE"}}`, ""},
		{"Content-Type", "application/json", `{"clientCountry":"NL","requestCountry":"DE"}`, ""},
		{"Content-Type", "application/json", `{"requestCountry":"FR",`, ""},
	} {
		h := make(http.Header)
		h.Set(tc.header, tc.value)
		if got := visitorCountry(h, []byte(tc.body)); got != tc.want {
			t.Errorf("%s %s: got %q, want %q", tc.header, tc.body, got, tc.want)
		}
	}
}

type siteConn struct {
	net.Conn
	tun bool
}

func (c siteConn) LocalAddr() net.Addr {
	if c.tun {
		return &net.TCPAddr{IP: net.ParseIP("172.31.254.1")}
	}
	return &net.TCPAddr{IP: net.ParseIP("192.0.2.1")}
}

func TestCustomSiteTrace(t *testing.T) {
	target, ok := customSite("https://test.example.org/check")
	if !ok {
		t.Fatal("invalid fixture")
	}
	for _, tc := range []struct {
		name, want string
		calls      int
	}{
		{"unrelated", "", 1}, {"header", "FR", 1}, {"trace", "DE", 2},
		{"different route", "", 2}, {"different host", "", 2}, {"restricted", "DE", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls, status, state := 0, 200, "ok"
			if tc.name == "restricted" {
				status, state = 403, "restricted"
			}
			tr := releaseTransport(func(req *http.Request) (*http.Response, error) {
				calls++
				if calls > tc.calls || req.URL.Host != target.host || req.URL.Scheme != "https" {
					t.Fatal("unexpected request")
				}
				conn := siteConn{tun: calls == 2 && tc.name == "different route"}
				httptrace.ContextClientTrace(req.Context()).GotConn(httptrace.GotConnInfo{Conn: conn})
				res := &http.Response{Request: req, StatusCode: status, Header: make(http.Header)}
				body := "page"
				if calls == 1 {
					if tc.name != "unrelated" {
						res.Header.Set("CF-Ray", "123-FRA")
					}
					if tc.name == "header" {
						res.Header.Set("X-Visitor-Country", "FR")
					}
				} else {
					if req.URL.RequestURI() != "/cdn-cgi/trace" {
						t.Fatal("wrong trace path")
					}
					host := target.host
					if tc.name == "different host" {
						host = "other.example.org"
					}
					res.StatusCode = 200
					body = "h=" + host + "\nip=192.0.2.1\nvisit_scheme=https\ncolo=AMS\nloc=DE"
				}
				res.Body = io.NopCloser(strings.NewReader(body))
				return res, nil
			})
			got := checkSiteWithTransport(t.Context(), "", target, tr)
			if calls != tc.calls || got.Country != tc.want || got.Status != status || got.State != state || got.Path != "outside" {
				t.Fatal(calls, got)
			}
		})
	}
}

func TestSpotifyFallback(t *testing.T) {
	const country = `{"countryCode":"IN"}`
	for _, tc := range []struct {
		name, primary, location, want string
		calls                         int
	}{
		{"primary", `{"countryCode":"SE"}`, "", "SE", 1},
		{"missing", "page", "", "IN", 2},
		{"unknown", `{"countryCode":"ZZ"}`, "", "IN", 2},
		{"redirect", "page", "/in-en/", "IN", 3},
		{"foreign", "page", "https://example.org/in-en/", "", 2},
		{"other route", "page", "", "", 2},
		{"timeout", "page", "", "", 2},
		{"restricted", "page", "", "", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			tr := releaseTransport(func(req *http.Request) (*http.Response, error) {
				calls++
				if calls > tc.calls || req.URL.Scheme != "https" {
					t.Fatal("unexpected request")
				}
				httptrace.ContextClientTrace(req.Context()).GotConn(httptrace.GotConnInfo{Conn: siteConn{tun: calls > 1 && tc.name == "other route"}})
				res := &http.Response{Request: req, StatusCode: 200, Header: make(http.Header)}
				body := tc.primary
				if calls == 2 {
					if req.URL.Host != "www.spotify.com" || req.URL.RequestURI() != regionPages["spotify"].path {
						t.Fatal("unexpected secondary endpoint")
					}
					if _, ok := req.Context().Deadline(); !ok {
						t.Fatal("unbounded fallback")
					}
					body = country
					switch {
					case tc.location != "":
						res.StatusCode = 302
						res.Header.Set("Location", tc.location)
					case tc.name == "timeout":
						return nil, context.DeadlineExceeded
					case tc.name == "restricted":
						res.StatusCode = 403
					}
				}
				res.Body = io.NopCloser(strings.NewReader(body))
				return res, nil
			})
			got := checkSiteWithTransport(t.Context(), "spotify", sites["spotify"], tr)
			if calls != tc.calls || got.Country != tc.want || got.Status != 200 || got.State != "ok" || got.Path != "outside" {
				t.Fatal(calls, got)
			}
		})
	}
}

func TestTraceFallbackKeepsRestriction(t *testing.T) {
	for _, primary := range []bool{false, true} {
		calls := 0
		tr := releaseTransport(func(req *http.Request) (*http.Response, error) {
			calls++
			httptrace.ContextClientTrace(req.Context()).GotConn(httptrace.GotConnInfo{Conn: siteConn{}})
			status, body := 200, "h="+req.URL.Host+"\nip=192.0.2.1\nvisit_scheme=https\nloc="
			switch calls {
			case 1:
				status, body = 403, "restricted"
			case 2:
				if primary {
					body += "DE"
				}
			case 3:
				if primary || req.URL.Host != "chat.openai.com" {
					t.Fatal("unexpected fallback")
				}
				body += "GB"
			default:
				t.Fatal("too many attempts")
			}
			return &http.Response{Request: req, StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
		})
		got := checkSiteWithTransport(t.Context(), "chatgpt", sites["chatgpt"], tr)
		want := "GB"
		if primary {
			want = "DE"
		}
		if got.Country != want || got.Status != 403 || got.State != "restricted" {
			t.Fatal(got)
		}
	}
}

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
