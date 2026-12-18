// Package profiles keeps imported proxy data independent of routing policy.
package profiles

import (
	"context"
	"encoding/base64"
	"encoding/hex"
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
	// Preserve the Xray-specific spider path on import. The sing-box
	// Reality outbound has no matching field.
	SpiderX string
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

func identity(s Server) Server { s.Label = ""; s.ID = ""; return s }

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
		s.Fingerprint = get("fp")
		if !validFingerprint(s.Fingerprint) {
			return s, badLink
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
		s.Fingerprint = get("fp")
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
	case "", "chrome", "firefox", "safari", "edge", "ios", "android", "random", "randomized":
		return true
	}
	return false
}

func linkText(raw []byte) (string, error) {
	if len(raw) == 0 || len(raw) > maxBytes {
		return "", errors.New("empty or oversized import")
	}
	body := strings.TrimSpace(strings.TrimPrefix(string(raw), "\ufeff"))
	if !strings.Contains(body, "://") {
		var err error
		body, err = decode(body)
		if err != nil {
			return "", errors.New("expected proxy links or Base64 subscription")
		}
	}
	return body, nil
}

func Parse(raw []byte) ([]Server, error) {
	body, err := linkText(raw)
	if err != nil {
		return nil, err
	}
	var out []Server
	seen := map[Server]bool{}
	for i, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		s, e := parseLink(line)
		if e != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, badLink)
		}
		key := identity(s)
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
func (s Server) Outbound(ep netip.AddrPort) map[string]any {
	type obj = map[string]any
	out := obj{"tag": "upstream", "server": ep.Addr().String(), "server_port": ep.Port(), "type": s.Scheme}
	switch s.Scheme {
	case "socks5":
		out["type"] = "socks"
		out["version"] = "5"
		if s.User != "" {
			out["username"] = s.User
			out["password"] = s.Password
		}
	case "ss":
		out["type"] = "shadowsocks"
		out["method"] = s.Method
		out["password"] = s.Password
	case "trojan", "vless", "hysteria2":
		if s.Scheme == "vless" {
			out["uuid"] = s.User
			if s.Flow != "" {
				out["flow"] = s.Flow
			}
		} else {
			out["password"] = s.Password
		}
		tls := obj{"enabled": true, "server_name": s.SNI}
		if s.ALPN != "" {
			tls["alpn"] = strings.Split(s.ALPN, ",")
		}
		if s.Obfs != "" {
			out["obfs"] = obj{"type": s.Obfs, "password": s.ObfsPassword}
		}
		if s.Fingerprint != "" && s.Scheme != "hysteria2" {
			tls["utls"] = obj{"enabled": true, "fingerprint": s.Fingerprint}
		}
		if s.PublicKey != "" {
			tls["reality"] = obj{"enabled": true, "public_key": s.PublicKey, "short_id": s.ShortID}
		}
		out["tls"] = tls
		if s.Transport == "ws" {
			ws := obj{"type": "ws", "path": s.Path}
			if s.WSHost != "" {
				ws["headers"] = obj{"Host": s.WSHost}
			}
			out["transport"] = ws
		}
	}
	return out
}
