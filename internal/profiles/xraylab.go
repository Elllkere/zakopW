package profiles

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

type transportOptions struct {
	Extra       xhttpOptions `json:",omitzero"`
	Mode        string       `json:",omitempty"`
	ServiceName string       `json:",omitempty"`
	Authority   string       `json:",omitempty"`
}

// TrialVLESS retains the original mask only in the console trial. Desktop
// converts it to bounded fragment settings before storage or service use.
type TrialVLESS struct {
	Server
	Network string
	Options transportOptions
	Mask    json.RawMessage
}

func TrialSubscription(ctx context.Context, client *http.Client, address string) (string, error) {
	body, err := fetch(ctx, client, address)
	if err != nil {
		return "", err
	}
	return linkText(body)
}

func ParseTrialVLESS(line string) (TrialVLESS, error) {
	var v TrialVLESS
	if len(line) > 65536 || !clean(line) {
		return v, badLink
	}
	u, e := url.Parse(line)
	if e != nil || u.Scheme != "vless" {
		return v, badLink
	}
	q, e := url.ParseQuery(u.RawQuery)
	if e != nil {
		return v, badLink
	}
	for _, vs := range q {
		if len(vs) != 1 || !clean(vs[0]) {
			return v, badLink
		}
	}
	pop := func(k string) string { s := q.Get(k); q.Del(k); return s }
	if q.Has("fm") {
		m := pop("fm")
		if !fragmentOnly(m) {
			return v, badLink
		}
		if !json.Valid([]byte(m)) {
			m, e = decode(m)
			if e != nil {
				return v, badLink
			}
		}
		v.Mask = json.RawMessage(m)
	}
	v.Network = q.Get("type")
	var xhost, xpath string
	switch v.Network {
	case "xhttp", "splithttp", "grpc":
		if q.Get("flow") != "" {
			return v, badLink
		}
		q.Set("type", "tcp")
		mode := pop("mode")
		if v.Network == "grpc" {
			if mode != "" && mode != "gun" && mode != "multi" {
				return v, badLink
			}
			v.Options.ServiceName, v.Options.Authority = pop("serviceName"), pop("authority")
			if mode == "multi" {
				v.Options.Mode = mode
			}
		} else {
			v.Network = "xhttp"
			if q.Has("extra") {
				v.Options.Extra, e = parseExtra(pop("extra"))
				if e != nil {
					return v, badLink
				}
			}
			if v.Options.Extra.Download.Port != 0 && mode == "stream-one" {
				return v, badLink
			}
			switch mode {
			case "", "auto", "packet-up", "stream-up", "stream-one":
			default:
				return v, badLink
			}
			xhost, xpath, v.Options.Mode = pop("host"), pop("path"), mode
		}
	}
	u.RawQuery = q.Encode()
	v.Server, e = parseLink(u.String())
	if e != nil {
		return TrialVLESS{}, badLink
	}
	if v.Network == "xhttp" {
		v.WSHost, v.Path = xhost, xpath
	} else if v.Network != "grpc" {
		v.Network = v.Transport
	}
	return v, nil
}

func (v TrialVLESS) XrayOutbound(ep netip.AddrPort) map[string]any {
	type obj = map[string]any
	netw := v.Network
	if netw == "" {
		netw = v.Transport
	}
	stream := obj{"network": netw}
	tls := obj{"serverName": v.SNI}
	if v.Fingerprint != "" {
		tls["fingerprint"] = v.Fingerprint
	}
	if v.PublicKey != "" {
		stream["security"] = "reality"
		tls["password"], tls["shortId"], tls["spiderX"] = v.PublicKey, v.ShortID, v.SpiderX
		stream["realitySettings"] = tls
	} else {
		stream["security"] = "tls"
		if v.ALPN != "" {
			tls["alpn"] = strings.Split(v.ALPN, ",")
		}
		stream["tlsSettings"] = tls
	}
	switch netw {
	case "ws":
		stream["wsSettings"] = obj{"path": v.Path, "host": v.WSHost}
	case "xhttp":
		settings := obj{"host": v.WSHost, "path": v.Path, "mode": v.Options.Mode}
		if v.Options.Extra != (xhttpOptions{}) {
			settings["extra"] = v.Options.Extra
		}
		stream["xhttpSettings"] = settings
	case "grpc":
		stream["grpcSettings"] = obj{"serviceName": v.Options.ServiceName, "authority": v.Options.Authority, "multiMode": v.Options.Mode == "multi"}
	}
	if len(v.Mask) > 0 {
		stream["finalmask"] = v.Mask
	}
	user := obj{"id": v.User, "encryption": "none", "flow": v.Flow}
	peer := obj{"address": ep.Addr().String(), "port": ep.Port(), "users": []obj{user}}
	return obj{"protocol": "vless", "tag": "upstream", "streamSettings": stream, "settings": obj{"vnext": []obj{peer}}}
}
