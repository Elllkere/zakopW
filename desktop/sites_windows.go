package main

import (
	"context"
	"encoding/json"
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

	"golang.org/x/text/language"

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

var regions = map[string][]*regexp.Regexp{
	"youtube": {
		regexp.MustCompile(`"GL"\s*:\s*"([A-Z]{2})"`),
		regexp.MustCompile(`"(?:countryCode|country_code)"\s*:\s*"([A-Z]{2})"`),
		regexp.MustCompile(`id="country-code"[^>]*>\s*([A-Z]{2})\s*<`),
	},
	"netflix": {regexp.MustCompile(`"requestCountry"\s*:\s*"([a-zA-Z]{2})"`)},
	"spotify": {regexp.MustCompile(`"countryCode"\s*:\s*"([a-zA-Z]{2})"`)},
	"gemini":  {regexp.MustCompile(`,2,1,200,"([A-Z]{3})\b`)},
}

func countryCode(s string) string {
	r, err := language.ParseRegion(s)
	if err != nil || !r.IsCountry() || r.IsPrivateUse() || len(r.String()) != 2 {
		return ""
	}
	return r.String()
}

// Only use fields describing this request. A page's language, an account's
// country and the CDN location can all differ from the visitor's country.
func visitorCountry(h http.Header, body []byte) string {
	var found string
	conflict := false
	add := func(raw string) {
		s := strings.ToUpper(strings.TrimSpace(raw))
		if len(s) != 2 || s[0] < 'A' || s[0] > 'Z' || s[1] < 'A' || s[1] > 'Z' {
			return
		}
		if code := countryCode(s); code != "" {
			if found != "" && code != found {
				conflict = true
			}
			found = code
		}
	}
	for _, name := range []string{
		"CF-IPCountry", "CloudFront-Viewer-Country", "X-Vercel-IP-Country",
		"X-GeoIP-Country-Code", "X-GeoIP-Country", "X-IP-Country", "X-Geo-Country",
		"X-Visitor-Country", "X-Visitor-Country-Code", "X-Client-Country", "X-Client-Country-Code",
	} {
		for _, v := range h.Values(name) {
			add(v)
		}
	}
	// Read only top-level fields of a complete JSON object, never arbitrary
	// country codes from HTML, lists of supported markets or nested profiles.
	media, _, _ := strings.Cut(h.Get("Content-Type"), ";")
	if strings.EqualFold(strings.TrimSpace(media), "application/json") {
		var obj map[string]json.RawMessage
		if json.Unmarshal(body, &obj) == nil {
			var ip string
			_ = json.Unmarshal(obj["ip"], &ip)
			addr, _ := netip.ParseAddr(ip)
			for key, value := range obj {
				switch strings.ReplaceAll(strings.ToLower(key), "_", "") {
				case "visitorcountry", "visitorcountrycode", "clientcountry", "clientcountrycode",
					"requestcountry", "requestcountrycode", "ipcountry", "ipcountrycode", "geoipcountrycode":
				case "countrycode", "country":
					if !addr.IsGlobalUnicast() || addr.IsPrivate() {
						continue
					}
				default:
					continue
				}
				var s string
				if json.Unmarshal(value, &s) == nil {
					add(s)
				}
			}
		}
	}
	if conflict {
		return ""
	}
	return found
}

func siteRegion(id string, body []byte) string {
	for _, re := range regions[id] {
		var found string
		for _, match := range re.FindAllSubmatch(body, -1) {
			code := countryCode(string(match[1]))
			if code == "" {
				continue
			}
			// A country selector can also contain a list of supported markets.
			if found != "" && code != found {
				return ""
			}
			found = code
		}
		if found != "" {
			return found
		}
	}
	return ""
}

var regionPages = map[string]siteTarget{
	"spotify": {"www.spotify.com", "/api/content/v1/country-selector?platform=web&format=json", false},
	"netflix": {"www.netflix.com", "/title/80018499", false},
	"youtube": {"www.youtube.com", "/premium?hl=en", false},
	"chatgpt": {"chat.openai.com", "/cdn-cgi/trace", true},
}

var marketPath = regexp.MustCompile(`^/([a-z]{2})(?:-[a-z]{2})?(?:/|$)`)

func fallbackRegion(ctx context.Context, c *http.Client, id, path string) string {
	page, ok := regionPages[id]
	if !ok || path == "" || ctx.Err() != nil {
		return ""
	}
	extra, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	r, body, meta := siteRequest(extra, c, page, page.path, 768<<10)
	defer clear(body)
	if r.State != "ok" || r.Path != path {
		return ""
	}
	if page.trace {
		code, _ := traceCountryFor(body, page.host)
		return countryCode(code)
	}
	if id == "spotify" || id == "netflix" {
		if m := marketPath.FindStringSubmatch(meta.path); m != nil {
			if code := countryCode(m[1]); code != "" {
				return code
			}
		}
	}
	return siteRegion(id, body)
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

type siteMetadata struct {
	path   string
	header http.Header
}

func siteRequest(ctx context.Context, c *http.Client, target siteTarget, path string, limit int64) (SiteResult, []byte, siteMetadata) {
	r := SiteResult{State: "failed"}
	start := time.Now()
	var route atomic.Value
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { route.Store(sitePath(info.Conn.LocalAddr())) }}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), "GET", "https://"+target.host+path, nil)
	if err != nil {
		return r, nil, siteMetadata{}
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
		return r, nil, siteMetadata{}
	}
	defer res.Body.Close()
	r.Status = res.StatusCode
	r.Millis = max(1, time.Since(start).Milliseconds())
	body, err := io.ReadAll(io.LimitReader(res.Body, limit))
	if err == nil {
		r.State = siteState(r.Status, body)
	}
	return r, body, siteMetadata{res.Request.URL.EscapedPath(), res.Header}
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
	return checkSiteWithTransport(ctx, id, target, tr)
}

func checkSiteWithTransport(ctx context.Context, id string, target siteTarget, tr http.RoundTripper) SiteResult {
	c := &http.Client{Transport: tr, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 4 || req.URL.Scheme != "https" || req.URL.Host != via[0].URL.Host || req.URL.User != nil {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	limit := int64(768 << 10)
	if id == "gemini" {
		// The region marker can follow a large inline application bundle.
		limit = 4 << 20
	}
	r, body, meta := siteRequest(ctx, c, target, target.path, limit)
	defer clear(body)
	if r.Status == 0 {
		return r
	}
	const tracePath = "/cdn-cgi/trace"
	if target.path == tracePath || meta.path == tracePath {
		if code, valid := traceCountryFor(body, target.host); valid {
			r.Country = countryCode(code)
		} else if id == "cloudflare" && r.State == "ok" {
			r.State = "failed"
		}
		return r
	}
	if r.State == "ok" {
		r.Country = siteRegion(id, body)
	}
	if r.Country == "" {
		r.Country = visitorCountry(meta.header, body)
	}
	if r.Country != "" || r.Path == "" || ctx.Err() != nil {
		return r
	}
	// A separate trace may identify this host's exit even when its landing
	// page returned a challenge. It must not turn a blocked page into success.
	cloudflare := meta.header.Get("CF-Ray") != "" || strings.EqualFold(meta.header.Get("Server"), "cloudflare")
	if target.trace || (cloudflare && (r.State == "ok" || r.State == "restricted")) {
		extra, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		trRes, b, trMeta := siteRequest(extra, c, target, tracePath, 8192)
		cancel()
		defer clear(b)
		if trRes.State == "ok" && trRes.Path == r.Path && trMeta.path == tracePath {
			code, _ := traceCountryFor(b, target.host)
			r.Country = countryCode(code)
		}
	}
	if r.Country == "" && (target.trace || r.State == "ok") {
		r.Country = fallbackRegion(ctx, c, id, r.Path)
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
