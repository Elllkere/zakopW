package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"zakopw/internal/desk"
	"zakopw/internal/layout"
	"zakopw/internal/policy"
	"zakopw/internal/profiles"
)

// No accounts, browser cookies, environment proxy or redirects
// to unrelated hosts. The desktop process takes the ordinary Windows route.
type siteTarget struct {
	host, path string
	trace      bool
}

var sites = map[string]siteTarget{
	"youtube":    {"www.youtube.com", "/", false},
	"discord":    {"discord.com", "/api/v10/gateway", true},
	"chatgpt":    {"chatgpt.com", "/", true},
	"claude":     {"claude.ai", "/", true},
	"gemini":     {"gemini.google.com", "/", false},
	"netflix":    {"www.netflix.com", "/", false},
	"spotify":    {"open.spotify.com", "/", false},
	"github":     {"github.com", "/", false},
	"cloudflare": {"www.cloudflare.com", "/cdn-cgi/trace", true},
}

type SiteResult struct {
	State, Country, Path string
	Status               int
	Millis               int64
}

var regions = map[string]*regexp.Regexp{
	"youtube": regexp.MustCompile(`"GL"\s*:\s*"([A-Z]{2})"`),
	"netflix": regexp.MustCompile(`"requestCountry"\s*:\s*"([A-Z]{2})"`),
	"spotify": regexp.MustCompile(`"countryCode"\s*:\s*"([A-Z]{2})"`),
}

func siteRegion(id string, body []byte) string {
	if re := regions[id]; re != nil {
		if m := re.FindSubmatch(body); len(m) > 1 {
			return string(m[1])
		}
	}
	return ""
}
func siteState(status int, body []byte) string {
	switch {
	case status == 403 || status == 401 || status == 451:
		return "restricted"
	case status == 429:
		return "limited"
	case status >= 300 && status < 400:
		return "redirect"
	case status < 200 || status >= 300 || len(body) == 0:
		return "failed"
	}
	s := strings.ToLower(string(body[:min(len(body), 65536)]))
	for _, block := range []string{"<title>just a moment...", "<title>access denied", "unsupported_country_region_territory", "not available in your country", "not available in your region", "cf-chl-widget-"} {
		if strings.Contains(s, block) {
			return "restricted"
		}
	}
	return "ok"
}

func sitePath(addr net.Addr) string {
	if v, ok := addr.(*net.TCPAddr); ok {
		ip, ok := netip.AddrFromSlice(v.IP)
		if ok {
			if ip.Unmap() == netip.MustParsePrefix(policy.Local4).Addr() || ip == netip.MustParsePrefix(policy.Local6).Addr() {
				return "tun"
			}
			return "outside"
		}
	}
	return ""
}
func siteRequest(ctx context.Context, c *http.Client, target siteTarget, path string, limit int64) (SiteResult, []byte) {
	r := SiteResult{State: "failed"}
	start := time.Now()
	var route atomic.Value
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { route.Store(sitePath(info.Conn.LocalAddr())) }}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), "GET", "https://"+target.host+path, nil)
	if err != nil {
		return r, nil
	}
	req.Header.Set("Accept", "text/html,application/json,text/plain,*/*")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")
	res, err := c.Do(req)
	r.Path, _ = route.Load().(string)
	if err != nil {
		var dns *net.DNSError
		if errors.Is(err, context.DeadlineExceeded) {
			r.State = "timeout"
		} else if errors.As(err, &dns) {
			r.State = "dns"
		}
		return r, nil
	}
	defer res.Body.Close()
	r.Status = res.StatusCode
	r.Millis = max(1, time.Since(start).Milliseconds())
	body, err := io.ReadAll(io.LimitReader(res.Body, limit))
	if err == nil {
		r.State = siteState(r.Status, body)
	}
	return r, body
}

func checkSite(ctx context.Context, id string) SiteResult {
	target, ok := sites[id]
	if !ok {
		return SiteResult{State: "failed"}
	}
	return checkTarget(ctx, id, target)
}

func checkTarget(ctx context.Context, id string, target siteTarget) SiteResult {
	tr := &http.Transport{ForceAttemptHTTP2: true}
	if id == "" {
		d := &net.Dialer{ControlContext: func(_ context.Context, _, address string, _ syscall.RawConn) error {
			if !publicTestAddress(address) {
				return errors.New("non-public test destination")
			}
			return nil
		}}
		tr.DialContext = d.DialContext
	}
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 4 || req.URL.Scheme != "https" || req.URL.Host != target.host || req.URL.User != nil {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	r, body := siteRequest(ctx, c, target, target.path, 768<<10)
	defer clear(body)
	if r.Status == 0 {
		return r
	}
	if !target.trace {
		if r.State == "ok" {
			r.Country = siteRegion(id, body)
		}
		return r
	}
	// A separate trace may identify this host's exit even when its landing
	// page returned a challenge. It must not turn a blocked page into success.
	if target.path != "/cdn-cgi/trace" {
		extra, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		defer cancel()
		trRes, b := siteRequest(extra, c, target, "/cdn-cgi/trace", 8192)
		defer clear(b)
		if trRes.State != "ok" || trRes.Path != r.Path {
			return r
		}
		body = b
	}
	code, valid := traceCountryFor(body, target.host)
	if valid {
		r.Country = code
	} else if id == "cloudflare" && r.State == "ok" {
		r.State = "failed"
	}
	return r
}
func (a *App) CheckSite(id string) SiteResult {
	target, ok := sites[id]
	if !ok {
		return SiteResult{State: "failed"}
	}
	return a.runSite(id, target)
}

var siteLabel = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

// Custom tests are public HTTPS pages, not subscription URLs or LAN probes.
func customSite(address string) (siteTarget, bool) {
	if len(address) > 2048 || strings.ContainsAny(address, "?#\\") {
		return siteTarget{}, false
	}
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Host != u.Hostname() || len(u.Host) > 253 {
		return siteTarget{}, false
	}
	host := strings.ToLower(u.Host)
	parts := strings.Split(host, ".")
	if len(parts) < 2 {
		return siteTarget{}, false
	}
	for _, part := range parts {
		if !siteLabel.MatchString(part) {
			return siteTarget{}, false
		}
	}
	last := parts[len(parts)-1]
	if len(last) < 2 || last[0] < 'a' || last[0] > 'z' || last == "localhost" || last == "local" || last == "internal" || last == "lan" || strings.HasSuffix(host, ".home.arpa") {
		return siteTarget{}, false
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return siteTarget{host, path, path == "/cdn-cgi/trace"}, true
}

// Check the actual dial target, including every IPv4/IPv6 candidate. Allow
// the synthetic addresses used by the local tunnel and router.
func publicTestAddress(address string) bool {
	ap, err := netip.ParseAddrPort(address)
	if err != nil || ap.Port() != 443 {
		return false
	}
	ip := ap.Addr().Unmap()
	return ip.Zone() == "" && ip.IsGlobalUnicast() && !ip.IsPrivate() && !netip.MustParsePrefix("100.64.0.0/10").Contains(ip) && !netip.MustParsePrefix("0.0.0.0/8").Contains(ip) && !netip.MustParsePrefix("240.0.0.0/4").Contains(ip)
}
func (a *App) CheckWebsite(address string) SiteResult {
	target, ok := customSite(address)
	if !ok {
		return SiteResult{State: "failed"}
	}
	for id, preset := range sites {
		if target.host == preset.host && target.path == preset.path {
			return a.runSite(id, preset)
		}
	}
	return a.runSite("", target)
}
func (a *App) runSite(id string, target siteTarget) SiteResult {
	if a.exiting.Load() {
		return SiteResult{State: "failed"}
	}
	if a.siteChecks.Add(1) > 3 {
		a.siteChecks.Add(-1)
		return SiteResult{State: "failed"}
	}
	defer a.siteChecks.Add(-1)
	ctx, cancel := context.WithTimeout(a.ctx, 12*time.Second)
	defer cancel()
	return checkTarget(ctx, id, target)
}

// Never fall back to a direct country lookup if a proxy check fails.
func (a *App) ActiveCountry(id string) string {
	if id == "" || a.exiting.Load() || a.Status() != "connected" || !a.locating.CompareAndSwap(false, true) {
		return ""
	}
	defer a.locating.Store(false)
	s, err := profiles.Active(desk.DB(a.root))
	if err != nil || s.ID != id {
		return ""
	}
	var opts routing
	if _, err = a.readRules(&opts); err != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(a.ctx, 10*time.Second)
	defer cancel()
	if opts.Mode == "global" {
		r := checkSite(ctx, "cloudflare")
		if r.State == "ok" && r.Path == "tun" {
			return r.Country
		}
		return ""
	}
	core := layout.DesktopCore()
	if core == "" {
		return ""
	}
	_, country := probeProxy(ctx, core, s)
	return country
}
