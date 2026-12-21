package profiles

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestSubscriptionRateLimit(t *testing.T) {
	var count atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		count.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer server.Close()
	_, err := fetch(t.Context(), server.Client(), server.URL+"/secret")
	if err != ErrSubscriptionRateLimit || count.Load() != 1 {
		t.Fatal("expected redacted 429 without automatic retries")
	}
}
func TestSubscriptionCertificateRejectedWithoutURL(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool()}}}
	if _, err := RealityLink(context.Background(), client, server.URL+"/secret", ""); err != ErrSubscriptionTLS {
		t.Fatal("expected a redacted certificate error")
	}
}

func TestRealitySubset(t *testing.T) {
	const test = "vless://384e2db8-42b6-49ad-9a7c-542ef2d03152@203.0.113.2:443?security=reality&type=tcp&encryption=none&pbk=2IOY-NzfrPlFFaTb6ghMOCHxpQcRuoBxp1f-TA5nXwg&sid=1234&spx=%2Fprobe&fp=chrome&sni=host.test"
	const hint = "&support-x25519mlkem768="
	for _, invalid := range []string{"", "yes", "true" + hint + "0"} {
		if _, e := Parse([]byte(test + hint + invalid)); e == nil {
			t.Fatal("invalid capability accepted")
		}
	}
	for _, value := range []string{"true", "false"} {
		if s, e := parseLink(test + hint + value); e != nil || s.SupportsX25519MLKEM768 != value {
			t.Fatal("invalid capability decode")
		}
	}
	other := strings.Replace(test, "203.0.113.2", "203.0.113.3", 1)
	body := "hysteria2://example.test\n" + other + "\n" + test + "#new-label"
	encoded := base64.StdEncoding.EncodeToString([]byte(body))
	for _, data := range []string{body, encoded} {
		link, e := findReality([]byte(data), test+"#old-label")
		if e != nil || link != test+"#new-label" {
			t.Fatal(e)
		}
		parsed, e := Parse([]byte(link))
		if e != nil || len(parsed) != 1 || parsed[0].SpiderX != "/probe" {
			t.Fatal("missing spx", e)
		}
	}
	if _, e := findReality([]byte(other), test); e == nil {
		t.Fatal("silently switched to another server")
	}
	rotated := strings.Replace(test, "sid=1234", "sid=abcd", 1) + hint + "true"
	second := strings.Replace(rotated, "sid=abcd", "sid=0000", 1)
	if got, err := findReality([]byte(other+"\n"+rotated), test); err != nil || got != rotated {
		t.Fatal("expected current short ID from matching subscription")
	}
	if got, err := findReality([]byte(rotated+"\n"+second+"\n"+test), test); err != nil || got != test {
		t.Fatal("exact match should have priority")
	}
	for _, mismatch := range []string{
		rotated + "\n" + second,
		strings.Replace(rotated, "384e2db8", "00000000", 1),
		strings.Replace(rotated, "pbk=2", "pbk=3", 1),
		rotated + "&flow=xtls-rprx-vision",
		strings.Replace(rotated, ":443", ":444", 1),
	} {
		if _, e := findReality([]byte(mismatch), test); e == nil {
			t.Fatal("ambiguous or different connection accepted")
		}
	}
	updated := strings.Replace(rotated, "host.test", "other.test", 1)
	if got, err := findReality([]byte(updated), test); err != nil || got != updated {
		t.Fatal("expected current server configuration without merging fields")
	}
	if got, err := findReality([]byte(updated+"\n"+rotated), test); err != nil || got != rotated {
		t.Fatal("expected the matching TLS profile")
	}
	if _, e := Parse([]byte(body)); e == nil {
		t.Fatal("mixed source replaced a complete catalog")
	}
}

func TestRealityTransportMatch(t *testing.T) {
	for _, opts := range []string{"grpc&serviceName=demo", "xhttp&path=%2Fdemo"} {
		link := strings.Replace(hybridVL, "type=tcp", "type="+opts, 1)
		if got, err := findReality([]byte(link), link); err != nil || got != link {
			t.Fatal("missing Xray transport")
		}
		if _, err := findReality([]byte(strings.Replace(link, "demo", "other", 1)), link); err == nil {
			t.Fatal("matched different transport options")
		}
	}
}
