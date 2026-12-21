// Package profiles keeps imported proxy data independent of routing policy.
package profiles

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

const maxBytes = 4 << 20
const maxServers = 4096

var badLink = errors.New("invalid or unsupported proxy link")
var uuid = regexp.MustCompile("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

// Server is the persisted schema, separate from the core's runtime JSON.
type Server struct {
	desktopFields
	Pool           *Pool  `json:",omitempty"`
	UnsupportedKey string `json:",omitempty"`
	Issue          string `json:",omitempty"` // catalog-only diagnostic, never sent to the service
	SpiderX        string
	// Link metadata. Leave TLS negotiation to the selected uTLS fingerprint.
	SupportsX25519MLKEM768                     string
	ID, Label, Scheme, Host                    string
	Port                                       uint16
	User, Password, Method                     string
	SNI, Flow, Fingerprint, PublicKey, ShortID string
	Transport, Path, WSHost                    string
	ALPN                                       string
	Obfs, ObfsPassword                         string
}

func matchKey(s Server) Server {
	if s.Scheme == "balancer" || s.UnsupportedKey != "" {
		return Server{Scheme: s.Scheme, Label: s.Label, UnsupportedKey: s.UnsupportedKey}
	}
	return identity(s)
}

func identity(s Server) Server { s.Label = ""; s.ID = ""; s.Issue = ""; return s }

func decode(s string) (string, error) {
	s = strings.NewReplacer("-", "+", "_", "/").Replace(s)
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		b, err = base64.RawStdEncoding.DecodeString(s)
	}
	if err != nil || !utf8.Valid(b) {
		return "", badLink
	}
	return string(b), nil
}
func clean(s string) bool { return utf8.ValidString(s) && strings.IndexFunc(s, unicode.IsControl) < 0 }
func hostname(s string) (string, error) {
	if ip, e := netip.ParseAddr(s); e == nil {
		if ip.Zone() != "" || ip.Is4In6() || !ip.IsGlobalUnicast() {
			return "", badLink
		}
		return ip.String(), nil
	}
	host, e := idna.Lookup.ToASCII(strings.TrimSuffix(s, "."))
	if e != nil || len(host) > 253 || !strings.Contains(host, ".") {
		return "", badLink
	}
	for _, l := range strings.Split(host, ".") {
		if len(l) == 0 || len(l) > 63 {
			return "", badLink
		}
	}
	return strings.ToLower(host), nil
}

func parseLink(line string) (Server, error) {
	var s Server
	if len(line) > 8192 || !clean(line) {
		return s, badLink
	}
	u, e := url.Parse(line)
	if e != nil || u.Opaque != "" || u.Host == "" || (u.Path != "" && u.Path != "/") || !clean(u.Fragment) || len(u.Fragment) > 512 {
		return s, badLink
	}
	s.Host, e = hostname(u.Hostname())
	if e != nil {
		return s, badLink
	}
	portText := u.Port()
	if (u.Scheme == "hy2" || u.Scheme == "hysteria2") && portText == "" && !strings.HasSuffix(u.Host, ":") {
		portText = "443"
	}
	port, e := strconv.ParseUint(portText, 10, 16)
	if port == 0 || e != nil {
		return s, badLink
	}
	s.Port = uint16(port)
	s.Scheme = u.Scheme
	s.Label = strings.TrimSpace(u.Fragment)
	if s.Label == "" {
		s.Label = net.JoinHostPort(s.Host, portText)
	}
	q, e := url.ParseQuery(u.RawQuery)
	if e != nil {
		return s, badLink
	}
	for _, v := range q {
		if len(v) != 1 || !clean(v[0]) {
			return s, badLink
		}
	}
	get := func(key string) string { v := q.Get(key); q.Del(key); return v }
	s.User = u.User.Username()
	pass, hasPass := u.User.Password()
	if !clean(s.User) || !clean(pass) {
		return s, badLink
	}
	switch s.Scheme {
	case "socks5", "socks":
		s.Scheme = "socks5"
		if u.User != nil && (s.User == "" || !hasPass || pass == "" || len(pass) > 255 || len(s.User) > 255) {
			return s, badLink
		}
		s.Password = pass
	case "ss":
		if !hasPass {
			pair, err := decode(s.User)
			if err != nil {
				return s, badLink
			}
			s.User, pass, hasPass = strings.Cut(pair, ":")
		}
		if !hasPass || pass == "" || !clean(pass) {
			return s, badLink
		}
		switch s.User {
		case "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305":
		default:
			return s, badLink
		}
		s.Method, s.User, s.Password = s.User, "", pass
	case "hysteria2", "hy2":
		s.Scheme = "hysteria2"
		if s.User == "" || (hasPass && pass == "") {
			return s, badLink
		}
		s.Password, s.User = s.User, ""
		if hasPass {
			s.Password += ":" + pass
		}
		if sec := get("security"); sec != "" && sec != "tls" {
			return s, badLink
		}
		for _, k := range []string{"insecure", "allowInsecure"} {
			if q.Has(k) {
				if v := get(k); v != "0" && v != "false" {
					return s, badLink
				}
			}
		}
		s.SNI = get("sni")
		if s.SNI == "" {
			s.SNI = s.Host
		} else if s.SNI, e = hostname(s.SNI); e != nil {
			return s, badLink
		}
		s.ALPN = get("alpn")
		if s.ALPN != "" && s.ALPN != "h3" {
			return s, badLink
		}
		// Browser labels in panel exports are not QUIC TLS settings.
		s.Fingerprint = strings.ToLower(get("fp"))
		if !validFingerprint(s.Fingerprint) {
			return s, badLink
		}
		if q.Has("fm") {
			s.QUIC, e = parseQUIC(get("fm"))
			if e != nil {
				return s, badLink
			}
		}
		if q.Has("obfs") || q.Has("obfs-password") {
			s.Obfs, s.ObfsPassword = get("obfs"), get("obfs-password")
			if s.Obfs != "salamander" || s.ObfsPassword == "" {
				return s, badLink
			}
		}
	case "trojan", "vless":
		if s.User == "" || hasPass {
			return s, badLink
		}
		security := get("security")
		if s.Scheme == "trojan" {
			if security != "" && security != "tls" {
				return s, badLink
			}
			s.Password, s.User = s.User, ""
		} else {
			if !uuid.MatchString(s.User) || (security != "tls" && security != "reality") {
				return s, badLink
			}
			if enc := get("encryption"); enc != "" && enc != "none" {
				return s, badLink
			}
			s.Flow = get("flow")
			if s.Flow != "" && s.Flow != "xtls-rprx-vision" {
				return s, badLink
			}
		}
		s.SNI = get("sni")
		if s.SNI == "" {
			s.SNI = s.Host
		} else if s.SNI, e = hostname(s.SNI); e != nil {
			return s, badLink
		}
		// Explicit defaults emitted by common URI exporters. Never relax TLS verification.
		for _, k := range []string{"allowInsecure", "insecure"} {
			if q.Has(k) {
				if v := get(k); v != "0" && v != "false" {
					return s, badLink
				}
			}
		}
		if q.Get("headerType") == "none" {
			q.Del("headerType")
		}
		s.Transport = get("type")
		switch s.Transport {
		case "", "tcp", "raw":
			s.Transport = "tcp"
		case "ws":
			if s.Flow != "" || security == "reality" {
				return s, badLink
			}
			s.Path = get("path")
			s.WSHost = get("host")
			if s.Path == "" {
				s.Path = "/"
			}
			if !strings.HasPrefix(s.Path, "/") {
				return s, badLink
			}
		default:
			return s, badLink
		}
		s.Fingerprint = strings.ToLower(get("fp"))
		if !validFingerprint(s.Fingerprint) {
			return s, badLink
		}
		if security == "reality" {
			s.SpiderX = get("spx")
			const hint = "support-x25519mlkem768"
			if q.Has(hint) {
				switch get(hint) {
				case "true", "1":
					s.SupportsX25519MLKEM768 = "true"
				case "false", "0":
					s.SupportsX25519MLKEM768 = "false"
				default:
					return s, badLink
				}
			}
			s.PublicKey = get("pbk")
			s.ShortID = get("sid")
			key, e := base64.RawURLEncoding.DecodeString(s.PublicKey)
			if e != nil || len(key) != 32 || len(s.ShortID) > 16 {
				return s, badLink
			}
			if _, e = hex.DecodeString(s.ShortID); e != nil {
				return s, badLink
			}
			if s.Fingerprint == "" {
				s.Fingerprint = "chrome"
			}
		}
		s.ALPN = get("alpn")
	default:
		return s, badLink
	}
	if len(q) != 0 {
		return s, badLink
	}
	return s, nil
}

func validFingerprint(v string) bool {
	switch v {
	case "", "chrome", "firefox", "safari", "edge", "ios", "android", "random", "randomized", "qq", "360", "randomizednoalpn", "hellogolang":
		return true
	}
	return false
}

func linkText(raw []byte) (string, error) {
	if len(raw) == 0 || len(raw) > maxBytes {
		return "", errors.New("empty or oversized import")
	}
	body := strings.TrimSpace(strings.TrimPrefix(string(raw), "\ufeff"))
	if !strings.Contains(body, "://") && !strings.HasPrefix(body, "{") && !strings.HasPrefix(body, "[") {
		var err error
		body, err = decode(body)
		if err != nil {
			return "", errors.New("expected proxy links or Base64 subscription")
		}
	}
	return body, nil
}

func Parse(raw []byte) ([]Server, error) { return parseList(raw, false) }

var schemeName = regexp.MustCompile("^[a-zA-Z][a-zA-Z0-9+.-]{0,31}$")

// The only optional FinalMask operation is outgoing TCP fragmentation.
// Do not drop other masks, protocol options, or an insecure TLS flag.
func fragmentOnly(value string) bool {
	raw := strings.TrimSpace(value)
	if !strings.HasPrefix(raw, "{") {
		decoded, err := decode(raw)
		if err != nil {
			return false
		}
		raw = decoded
	}
	var root map[string]json.RawMessage
	if json.Unmarshal([]byte(raw), &root) != nil || len(root) != 1 {
		return false
	}
	var layers []struct{ Type string }
	if json.Unmarshal(root["tcp"], &layers) != nil || len(layers) == 0 {
		return false
	}
	for _, layer := range layers {
		if layer.Type != "fragment" {
			return false
		}
	}
	return true
}

func subscriptionFallback(line string) (Server, bool) {
	u, err := url.Parse(line)
	if len(line) > 65536 || !clean(line) {
		return Server{}, false
	}
	if err != nil {
		row, ok := unavailableLink(line)
		row.Issue = "parameters"
		return row, ok
	}
	issue := "parameters"
	q, _ := url.ParseQuery(u.RawQuery)
	switch u.Scheme {
	case "vless", "trojan", "hysteria2", "hy2", "socks", "socks5", "ss":
		if _, e := hostname(u.Hostname()); e != nil {
			issue = "host"
			if u.Hostname() != "" && strings.Trim(u.Hostname(), "0123456789") == "" {
				issue = "placeholder"
			}
		} else if q.Get("insecure") == "1" || q.Get("allowInsecure") == "1" || q.Get("insecure") == "true" || q.Get("allowInsecure") == "true" {
			issue = "insecure"
		} else if q.Has("extra") {
			if extra, err := parseExtra(q.Get("extra")); err != nil || (extra.Download.Port != 0 && q.Get("mode") == "stream-one") {
				issue = "extra"
			}
		} else if q.Has("fm") {
			issue = "mask"
		} else if u.Scheme == "vless" && !uuid.MatchString(u.User.Username()) {
			issue = "uuid"
		} else if q.Get("sni") != "" {
			if _, e := hostname(q.Get("sni")); e != nil {
				issue = "sni"
			}
		}
	default:
		issue = "protocol"
	}
	row, ok := unavailableLink(line)
	row.Issue = issue
	return row, ok
}

// Keep only a public display label and a stable identity for unavailable
// records. Opaque authorities may contain a full base64 credential.
func unavailableLink(line string) (Server, bool) {
	scheme, rest, ok := strings.Cut(line, "://")
	if !ok || !schemeName.MatchString(scheme) || len(line) > 65536 || !clean(line) {
		return Server{}, false
	}
	raw, fragment, _ := strings.Cut(rest, "#")
	if raw == "" || strings.ContainsAny(raw, "<>") {
		return Server{}, false
	}
	scheme = strings.ToLower(scheme)
	if scheme == "http" || scheme == "https" || scheme == "file" {
		return Server{}, false
	}
	label, _ := url.PathUnescape(fragment)
	if scheme == "vmess" && label == "" {
		if data, err := decode(raw); err == nil {
			var v struct {
				PS string `json:"ps"`
			}
			if json.Unmarshal([]byte(data), &v) == nil {
				label = v.PS
			}
		}
	}
	if !clean(label) || len(label) > 512 || strings.Contains(label, "://") {
		label = ""
	}
	return Server{Scheme: scheme, Label: strings.TrimSpace(label), UnsupportedKey: fmt.Sprintf("%x", sha256.Sum256([]byte(scheme+"://"+raw)))}, true
}

func parseConnection(line string) (Server, error) {
	if scheme, _, _ := strings.Cut(line, ":"); strings.EqualFold(scheme, "vless") {
		return parseDesktopVLESS(line)
	}
	return parseLink(line)
}

func parseList(raw []byte, subscription bool) ([]Server, error) {
	return parseDrafts(raw, subscription, nil)
}
func parseDrafts(raw []byte, subscription bool, drafts map[string]string) ([]Server, error) {
	body, err := linkText(raw)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(body, "{") || strings.HasPrefix(body, "[") {
		rows := mergePools(nil, []byte(body))
		if len(rows) == 0 {
			return nil, badLink
		}
		if !subscription {
			for _, row := range rows {
				if row.Pool == nil {
					return nil, badLink
				}
			}
		}
		return rows, nil
	}
	var out []Server
	seen := map[Server]bool{}
	for i, line := range strings.Split(strings.TrimPrefix(body, "\ufeff"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		s, e := parseConnection(line)
		if e != nil {
			if !subscription {
				return nil, fmt.Errorf("line %d: %w", i+1, badLink)
			}
			var ok bool
			s, ok = subscriptionFallback(line)
			if !ok {
				continue
			}
		}
		if s.UnsupportedKey != "" && drafts != nil {
			drafts[s.UnsupportedKey] = line
		}
		key := matchKey(s)
		if seen[key] {
			continue
		}
		if len(out) == maxServers {
			return nil, errors.New("too many servers")
		}
		seen[key] = true
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil, errors.New("empty server list")
	}
	return out, nil
}

// Pin the address used for loop checks and by the core for the whole session.
// TLS continues to validate the original server name.
func (s Server) Endpoint(ctx context.Context) (netip.AddrPort, error) {
	ip, err := netip.ParseAddr(s.Host)
	if err != nil {
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", s.Host)
		if err != nil || len(ips) == 0 {
			return netip.AddrPort{}, errors.New("proxy name resolution failed")
		}
		ip = ips[0].Unmap()
	}
	return netip.AddrPortFrom(ip, s.Port), nil
}
