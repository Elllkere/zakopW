package health

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestVerifiedResponse(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "example.com" {
			http.Error(w, "host", 400)
			return
		}
		switch r.URL.Path {
		case "/204":
			w.WriteHeader(204)
		case "/redirect":
			http.Redirect(w, r, "/204", 302)
		case "/ok":
			w.Write([]byte("exact marker"))
		case "/big":
			w.Write([]byte("exact marker" + strings.Repeat("x", 65536)))
		case "/wait":
			<-r.Context().Done()
		default:
			w.Write([]byte("login"))
		}
	}))
	defer server.Close()
	addr := netip.MustParseAddrPort(server.Listener.Addr().String())
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	c := Checker{Roots: roots, Timeout: 2 * time.Second}
	for _, tc := range []struct {
		path, marker string
		ok           bool
	}{
		{"/204", "", true}, {"/ok", "marker", true}, {"/redirect", "", false}, {"/login", "marker", false}, {"/big", "marker", false}, {"/204", "marker", false}, {"/ok", "", false},
	} {
		r, e := c.request(context.Background(), addr.Addr(), Endpoint{"example.com", tc.path, tc.marker, addr.Addr()}, addr.Port())
		if (e == nil) != tc.ok || (tc.ok && r.Local.Addr() != addr.Addr()) {
			t.Errorf("%+v => %v %v", tc, r, e)
		}
	}
	endpoint := Endpoint{"example.com", "/204", "", addr.Addr()}
	untrusted := Checker{Roots: x509.NewCertPool(), Timeout: time.Second}
	if _, e := untrusted.request(context.Background(), addr.Addr(), endpoint, addr.Port()); e == nil {
		t.Fatal("untrusted CA accepted")
	}
	endpoint.Host = "wrong.invalid"
	if _, e := c.request(context.Background(), addr.Addr(), endpoint, addr.Port()); e == nil {
		t.Fatal("wrong hostname accepted")
	}
	endpoint.Host = "example.com"
	endpoint.Path = "/wait"
	c.Timeout = 120 * time.Millisecond
	if _, e := c.request(context.Background(), addr.Addr(), endpoint, addr.Port()); !errors.Is(e, context.DeadlineExceeded) {
		t.Fatalf("timeout: %v", e)
	}
}
func TestNoFallbackToSystemRoute(t *testing.T) {
	c := Checker{Timeout: time.Second}
	for _, src := range []netip.Addr{{}, netip.IPv4Unspecified(), netip.IPv6Loopback()} {
		if _, e := c.Check(context.Background(), src, []Endpoint{{IP: netip.MustParseAddr("127.0.0.1"), Host: "example.com", Path: "/"}}); e == nil {
			t.Fatal(src)
		}
	}
}
