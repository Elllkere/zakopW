package profiles

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"strings"
)

// Comparable for catalog matching. The nested channel can only be XHTTP,
// with no third channel, socket overrides, local files or custom dialers.
type downloadSettings struct {
	Address  string          `json:"address"`
	Port     uint16          `json:"port"`
	Network  string          `json:"network"`
	Security string          `json:"security"`
	TLS      downloadTLS     `json:"tlsSettings,omitzero"`
	Reality  downloadReality `json:"realitySettings,omitzero"`
	HTTP     downloadHTTP    `json:"xhttpSettings"`
}
type downloadTLS struct {
	ServerName    string   `json:"serverName"`
	Fingerprint   string   `json:"fingerprint,omitempty"`
	ALPN          alpnList `json:"alpn,omitempty"`
	AllowInsecure bool     `json:"allowInsecure,omitempty"`
}
type alpnList string

func (a *alpnList) UnmarshalJSON(b []byte) error {
	var values []string
	if json.Unmarshal(b, &values) != nil || len(values) > 4 {
		return badLink
	}
	for _, v := range values {
		switch v {
		case "h2", "http/1.1", "h3":
		default:
			return badLink
		}
	}
	*a = alpnList(strings.Join(values, ","))
	return nil
}
func (a alpnList) MarshalJSON() ([]byte, error) { return json.Marshal(strings.Split(string(a), ",")) }

type downloadReality struct {
	ServerName  string `json:"serverName"`
	Fingerprint string `json:"fingerprint"`
	PublicKey   string `json:"publicKey,omitempty"`
	Password    string `json:"password,omitempty"`
	ShortID     string `json:"shortId,omitempty"`
	SpiderX     string `json:"spiderX,omitempty"`
}
type downloadHTTP struct {
	Host string `json:"host,omitempty"`
	Path string `json:"path,omitempty"`
	Mode string `json:"mode,omitempty"`
	xhttpTuning
	Extra xhttpTuning `json:"extra,omitzero"`
}

func (d *downloadSettings) UnmarshalJSON(raw []byte) error {
	type plain downloadSettings
	var v plain
	if !decodeKnown(raw, &v) || v.Port == 0 || (v.Network != "xhttp" && v.Network != "splithttp") {
		return badLink
	}
	addr, err := hostname(v.Address)
	if err != nil {
		return badLink
	}
	v.Address, v.Network = addr, "xhttp"
	h := v.HTTP
	if !clean(h.Host+h.Path) || strings.ContainsAny(h.Host, " /?#@") || len(h.Host) > 512 || len(h.Path) > 4096 || (h.Path != "" && !strings.HasPrefix(h.Path, "/")) || !h.xhttpTuning.valid() || !h.Extra.valid() || (h.xhttpTuning != (xhttpTuning{}) && h.Extra != (xhttpTuning{})) {
		return badLink
	}
	switch h.Mode {
	case "", "auto", "stream-up", "stream-one", "packet-up":
	default:
		return badLink
	}
	switch v.Security {
	case "tls":
		if v.Reality != (downloadReality{}) || v.TLS.AllowInsecure || !validFingerprint(v.TLS.Fingerprint) {
			return badLink
		}
		if v.TLS.ServerName == "" {
			v.TLS.ServerName = v.Address
		}
		if v.TLS.ServerName, err = hostname(v.TLS.ServerName); err != nil {
			return badLink
		}
	case "reality":
		r := &v.Reality
		if v.TLS != (downloadTLS{}) || !validFingerprint(r.Fingerprint) || !clean(r.SpiderX) || len(r.SpiderX) > 1024 || (r.Password != "" && r.PublicKey != "") {
			return badLink
		}
		if r.Fingerprint == "" {
			r.Fingerprint = "chrome"
		}
		if r.ServerName, err = hostname(r.ServerName); err != nil {
			return badLink
		}
		key := r.PublicKey
		if key == "" {
			key = r.Password
		}
		decoded, e := base64.RawURLEncoding.DecodeString(key)
		if e != nil || len(decoded) != 32 || len(r.ShortID) > 16 {
			return badLink
		}
		if _, err = hex.DecodeString(r.ShortID); err != nil {
			return badLink
		}
	default:
		return badLink
	}
	*d = downloadSettings(v)
	return nil
}

// Resolve both legs before starting Xray. Preserve the original Host and
// SNI, and run the same route checks for both addresses in the controller.
func (s Server) Pin(ctx context.Context) (Server, netip.AddrPort, netip.AddrPort, error) {
	ep, err := s.Endpoint(ctx)
	var down netip.AddrPort
	d := &s.Extra.Download
	if err == nil && d.Port != 0 {
		if d.Address == s.Host {
			down = netip.AddrPortFrom(ep.Addr(), d.Port)
		} else {
			down, err = (Server{Host: d.Address, Port: d.Port}).Endpoint(ctx)
		}
		if err == nil {
			if !down.Addr().IsGlobalUnicast() {
				return s, ep, down, badLink
			}
			d.Address = down.Addr().String()
		}
	}
	return s, ep, down, err
}
