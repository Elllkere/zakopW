package profiles

import (
	"net/netip"
	"strings"

	"zakopw/internal/layout"
)

type desktopFields struct {
	QUIC quicOptions `json:",omitzero"`
	transportOptions
	Fragments fragments `json:",omitzero"`
}

func (s Server) hasMask() bool { return s.Fragments != (fragments{}) || s.QUIC != (quicOptions{}) }

func parseDesktopVLESS(line string) (Server, error) {
	v, e := ParseTrialVLESS(line)
	if e != nil {
		return Server{}, badLink
	}
	s := v.Server
	s.Transport = v.Network
	s.transportOptions = v.Options
	if s.Transport == "xhttp" && s.Path != "" && !strings.HasPrefix(s.Path, "/") {
		return Server{}, badLink
	}
	if len(s.Path) > 4096 || len(s.ServiceName) > 1024 || len(s.Authority) > 512 || len(s.WSHost) > 512 || strings.ContainsAny(s.Authority+s.WSHost, " /?#@") {
		return Server{}, badLink
	}
	s.Fragments, e = parseFragments(v.Mask)
	if e != nil {
		return Server{}, badLink
	}
	return s, nil
}

func (s Server) addTransport(put func(string, string)) {
	put("extra", optionJSON(s.Extra))
	put("mode", s.Mode)
	put("serviceName", s.ServiceName)
	put("authority", s.Authority)
	put("fm", string(s.Fragments.mask()))
}

// The service accepts only the existing typed, validated catalog format.
// Never pass raw stream settings from the UI to the privileged process.
func (s Server) DesktopOutbound(ep netip.AddrPort) map[string]any {
	if s.Issue != "" || !identity(s).ValidForService() {
		return nil
	}
	type obj = map[string]any
	settings := obj{"address": ep.Addr().String(), "port": ep.Port()}
	out := obj{"tag": "upstream", "settings": settings}
	switch s.Scheme {
	case "vless":
		v := TrialVLESS{Server: s, Network: s.Transport, Options: s.transportOptions, Mask: s.Fragments.mask()}
		return v.XrayOutbound(ep)
	case "socks5":
		out["protocol"] = "socks"
		if s.User != "" {
			settings["user"], settings["pass"] = s.User, s.Password
		}
	case "ss":
		out["protocol"] = "shadowsocks"
		settings["method"], settings["password"] = s.Method, s.Password
	case "trojan", "hysteria2":
		// The disposable image has a minimal Windows root store. Use the same
		// read-only bundle as encrypted DNS, never a path from the profile.
		tls := obj{"serverName": s.SNI, "disableSystemRoot": true,
			"certificates": []obj{{"usage": "verify", "oneTimeLoading": true, "certificateFile": layout.XrayRoots()}}}
		stream := obj{"security": "tls", "tlsSettings": tls}
		out["streamSettings"] = stream
		if s.Scheme == "trojan" {
			out["protocol"] = "trojan"
			settings["password"] = s.Password
			stream["network"] = s.Transport
			if s.Fingerprint != "" {
				tls["fingerprint"] = s.Fingerprint
			}
			if s.ALPN != "" {
				tls["alpn"] = strings.Split(s.ALPN, ",")
			}
			if s.Transport == "ws" {
				stream["wsSettings"] = obj{"path": s.Path, "host": s.WSHost}
			}
		} else {
			out["protocol"] = "hysteria"
			settings["version"] = 2
			tls["alpn"] = []string{"h3"}
			stream["network"] = "hysteria"
			stream["hysteriaSettings"] = obj{"version": 2, "auth": s.Password}
			mask := obj{}
			if s.QUIC != (quicOptions{}) {
				mask["quicParams"] = s.QUIC
			}
			if s.Obfs == "salamander" {
				mask["udp"] = []obj{{"type": "salamander", "settings": obj{"password": s.ObfsPassword}}}
			}
			if len(mask) > 0 {
				stream["finalmask"] = mask
			}
		}
	default:
		return nil
	}
	return out
}
