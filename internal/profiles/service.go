package profiles

import (
	"net"
	"net/url"
	"strconv"
)

// Reconstruct a supported URI and require a lossless pass through the
// normal parser. The elevated controller must not trust a serialized Server.
func (s Server) ValidForService() bool {
	if s.Pool != nil {
		p := s.Pool
		s.Pool = nil
		return s == (Server{Scheme: "balancer"}) && p.valid()
	}
	if s.ID != "" || s.Label != "" || s.Port == 0 {
		return false
	}
	u := url.URL{Scheme: s.Scheme, Host: net.JoinHostPort(s.Host, strconv.Itoa(int(s.Port)))}
	q := url.Values{}
	put := func(k, v string) {
		if v != "" {
			q.Set(k, v)
		}
	}
	switch s.Scheme {
	case "socks5":
		if s.User != "" {
			u.User = url.UserPassword(s.User, s.Password)
		}
	case "ss":
		u.User = url.UserPassword(s.Method, s.Password)
	case "hysteria2":
		u.User = url.User(s.Password)
		put("fm", s.QUIC.mask())
		put("obfs", s.Obfs)
		put("obfs-password", s.ObfsPassword)
	case "vless", "trojan":
		if s.Scheme == "vless" {
			s.addTransport(put)
			u.User = url.User(s.User)
			put("flow", s.Flow)
			q.Set("security", "tls")
			if s.PublicKey != "" {
				q.Set("security", "reality")
				put("pbk", s.PublicKey)
				put("sid", s.ShortID)
				put("spx", s.SpiderX)
				put("support-x25519mlkem768", s.SupportsX25519MLKEM768)
			}
		} else {
			u.User = url.User(s.Password)
		}
		put("type", s.Transport)
		put("path", s.Path)
		put("host", s.WSHost)
	default:
		return false
	}
	put("alpn", s.ALPN)
	put("fp", s.Fingerprint)
	put("sni", s.SNI)
	u.RawQuery = q.Encode()
	parsed, err := parseConnection(u.String())
	return err == nil && identity(parsed) == s
}
