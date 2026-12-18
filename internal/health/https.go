// Package health checks fresh, authenticated HTTPS responses without depending
// on the system proxy, DNS cache, or a connection opened via a different link.
package health

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"os"
	"time"
)

// Endpoint separates the dial address from the HTTPS identity. A successful
// check requires either an empty 204 or a 200 containing a known marker.
type Endpoint struct {
	Host, Path, Marker string
	IP                 netip.Addr
}

type Checker struct {
	Roots   *x509.CertPool
	Timeout time.Duration // per endpoint
}

type Result struct {
	Host   string
	Local  netip.AddrPort
	Status int
}

// New uses the system trust store unless an explicit CA bundle is provided.
func New(timeout time.Duration, roots string) (Checker, error) {
	c := Checker{Timeout: timeout}
	if roots == "" {
		return c, nil
	}
	b, e := os.ReadFile(roots)
	if e != nil {
		return Checker{}, e
	}
	c.Roots = x509.NewCertPool()
	if !c.Roots.AppendCertsFromPEM(b) {
		return Checker{}, errors.New("missing trust anchors")
	}
	return c, nil
}

// Check binds to a specific source on strong-host networks. Callers must
// ensure one gateway per NIC and family. Never retry with an unbound socket.
func (c Checker) Check(ctx context.Context, source netip.Addr, targets []Endpoint) (Result, error) {
	if !source.IsValid() || source.IsUnspecified() || source.IsMulticast() || source.Is4In6() {
		return Result{}, errors.New("need a specific local address")
	}
	var failures []error
	for _, t := range targets {
		if t.IP.BitLen() != source.BitLen() {
			continue
		}
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		r, e := c.Request(ctx, source, t)
		if e == nil {
			return r, nil
		}
		failures = append(failures, e)
	}
	if len(failures) == 0 {
		return Result{}, errors.New("no targets for source family")
	}
	return Result{}, errors.Join(failures...)
}

// Request also supports unbound application probes (zero source).
func (c Checker) Request(parent context.Context, source netip.Addr, t Endpoint) (Result, error) {
	return c.request(parent, source, t, 443)
}

func (c Checker) request(parent context.Context, source netip.Addr, t Endpoint, port uint16) (Result, error) {
	var r Result
	if c.Timeout <= 0 || !t.IP.IsValid() || t.IP.IsUnspecified() || t.IP.IsMulticast() || t.IP.Is4In6() || t.Host == "" || len(t.Path) == 0 || t.Path[0] != '/' {
		return r, errors.New("invalid HTTPS probe")
	}
	ctx, cancel := context.WithTimeout(parent, c.Timeout)
	defer cancel()
	d := net.Dialer{Timeout: c.Timeout}
	if source.IsValid() {
		if source.BitLen() != t.IP.BitLen() || source.IsUnspecified() {
			return r, errors.New("invalid source family")
		}
		d.LocalAddr = net.TCPAddrFromAddrPort(netip.AddrPortFrom(source, 0))
	}
	network := "tcp4"
	if t.IP.Is6() {
		network = "tcp6"
	}
	tr := &http.Transport{
		DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 32768,
		TLSClientConfig: &tls.Config{ServerName: t.Host, RootCAs: c.Roots, MinVersion: tls.VersionTLS12},
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, netip.AddrPortFrom(t.IP, port).String())
		},
	}
	defer tr.CloseIdleConnections()
	u := url.URL{Scheme: "https", Host: t.Host, Path: t.Path}
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		r.Local = info.Conn.LocalAddr().(*net.TCPAddr).AddrPort()
	}}
	req, e := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, u.String(), nil)
	if e != nil {
		return Result{}, e
	}
	// RoundTrip never follows a redirect to a captive portal.
	resp, e := tr.RoundTrip(req)
	if e != nil {
		return Result{}, fmt.Errorf("%s: %w", t.Host, e)
	}
	defer resp.Body.Close()
	r.Host = t.Host
	r.Status = resp.StatusCode
	if source.IsValid() && r.Local.Addr().Unmap() != source {
		return Result{}, errors.New("source changed")
	}
	if r.Status == 204 && t.Marker == "" {
		return r, nil
	}
	if r.Status == 200 && t.Marker != "" {
		b, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
		if err == nil && len(b) <= 65536 && bytes.Contains(b, []byte(t.Marker)) {
			return r, nil
		}
	}
	return Result{}, fmt.Errorf("%s: unexpected response (%d)", t.Host, r.Status)
}
