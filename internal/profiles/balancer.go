package profiles

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	strict "encoding/json/v2"
	"fmt"
	"slices"
	"strings"
	"time"
)

const MaxMembers = 128

// This is all a subscription can supply to the service. In particular no
// routing rules, outbound tags, arbitrary URLs or raw Xray JSON cross the pipe.
type Pool struct {
	Members   []Server
	Ping      PingConfig `json:",omitzero"`
	Expected  int
	Tolerance float64
	MaxRTT    string
	Baselines []string
}

func (s Server) Candidates() []Server {
	if s.Pool != nil {
		return s.Pool.Members
	}
	return []Server{s}
}

func (p Pool) valid() bool {
	if !p.Ping.valid() || len(p.Members) == 0 || len(p.Members) > MaxMembers || p.Expected < 0 || p.Expected > MaxMembers || p.Tolerance < 0 || p.Tolerance > 1 || len(p.Baselines) > 32 {
		return false
	}
	for _, v := range append([]string{p.MaxRTT}, p.Baselines...) {
		if v == "" {
			continue
		}
		d, e := time.ParseDuration(v)
		if e != nil || d < 0 || d > time.Minute {
			return false
		}
	}
	for _, s := range p.Members {
		if s.Pool != nil || !s.ValidForService() {
			return false
		}
	}
	return true
}

type feedConfig struct {
	Remarks          string
	BurstObservatory json.RawMessage
	Routing          struct {
		Rules     []struct{ BalancerTag string }
		Balancers []struct {
			Tag, FallbackTag string
			Selector         []string
			Strategy         struct {
				Type     string
				Settings json.RawMessage
			}
		}
	}
	Outbounds []json.RawMessage
}
type feedOutbound struct {
	Protocol, Tag string
	Settings      struct {
		Vnext []struct {
			Address string
			Port    uint16
			Users   []struct{ ID, Flow, Encryption string }
		}
		Servers []struct {
			Address, Password string
			Port              uint16
		}
	}
	StreamSettings struct {
		Network, Security string
		TLSSettings       *struct {
			ServerName, Fingerprint string
			ALPN                    []string
			AllowInsecure           bool
		}
		RealitySettings *struct{ ServerName, Fingerprint, PublicKey, ShortID, SpiderX string }
		TCPSettings     *struct{ Header struct{ Type string } }
		WSSettings      *struct {
			Host, Path string
			Headers    struct{}
		}
		XHTTPSettings *struct {
			Host, Path, Mode string
			xhttpOptions
			Extra xhttpOptions
		}
		GRPCSettings *struct {
			Authority, ServiceName string
			Mode                   json.RawMessage
			MultiMode              bool
		}
		FinalMask json.RawMessage
		// The controller owns socket policy. Reject overrides such as dialerProxy.
		Sockopt struct {
			TCPFastOpen, TCPNoDelay                bool
			TCPKeepAliveIdle, TCPKeepAliveInterval int32
		}
	}
}

func decodeKnown(raw []byte, v any) bool {
	return strict.Unmarshal(raw, v, strict.MatchCaseInsensitiveNames(true), strict.RejectUnknownMembers(true)) == nil
}

func feedMember(raw []byte) (Server, bool) {
	var o feedOutbound
	if !decodeKnown(raw, &o) {
		return Server{}, false
	}
	t := o.StreamSettings
	s := Server{Scheme: o.Protocol, Transport: t.Network}
	switch s.Scheme {
	case "vless":
		if len(o.Settings.Vnext) != 1 || len(o.Settings.Servers) != 0 {
			return Server{}, false
		}
		v := o.Settings.Vnext[0]
		if len(v.Users) != 1 || v.Users[0].Encryption != "none" {
			return Server{}, false
		}
		s.Host, s.Port, s.User, s.Flow = v.Address, v.Port, v.Users[0].ID, v.Users[0].Flow
	case "trojan":
		if len(o.Settings.Servers) != 1 || len(o.Settings.Vnext) != 0 {
			return Server{}, false
		}
		v := o.Settings.Servers[0]
		s.Host, s.Port, s.Password = v.Address, v.Port, v.Password
	default:
		return Server{}, false
	}
	var e error
	if s.Host, e = hostname(s.Host); e != nil {
		return Server{}, false
	}
	switch t.Security {
	case "tls":
		v := t.TLSSettings
		if v == nil || v.AllowInsecure || t.RealitySettings != nil {
			return Server{}, false
		}
		s.SNI, s.Fingerprint, s.ALPN = v.ServerName, v.Fingerprint, strings.Join(v.ALPN, ",")
	case "reality":
		v := t.RealitySettings
		if v == nil || v.PublicKey == "" || t.TLSSettings != nil {
			return Server{}, false
		}
		s.SNI, s.Fingerprint, s.PublicKey, s.ShortID, s.SpiderX = v.ServerName, v.Fingerprint, v.PublicKey, v.ShortID, v.SpiderX
		if s.Fingerprint == "" {
			s.Fingerprint = "chrome"
		}
	default:
		return Server{}, false
	}
	if s.SNI == "" {
		s.SNI = s.Host
	}
	if s.SNI, e = hostname(s.SNI); e != nil {
		return Server{}, false
	}
	s.Fingerprint = strings.ToLower(s.Fingerprint)
	switch s.Transport {
	case "tcp", "raw", "":
		if v := t.TCPSettings; v != nil && v.Header.Type != "" && v.Header.Type != "none" {
			return Server{}, false
		}
		s.Transport = "tcp"
	case "ws":
		v := t.WSSettings
		if v == nil {
			return Server{}, false
		}
		s.WSHost, s.Path = v.Host, v.Path
		if s.Path == "" {
			s.Path = "/"
		}
	case "xhttp", "splithttp":
		v := t.XHTTPSettings
		if s.Scheme != "vless" || v == nil {
			return Server{}, false
		}
		s.Transport, s.WSHost, s.Path, s.Mode = "xhttp", v.Host, v.Path, v.Mode
		s.Extra = v.xhttpOptions
		if v.Extra != (xhttpOptions{}) {
			if s.Extra != (xhttpOptions{}) {
				return Server{}, false
			}
			s.Extra = v.Extra
		}
	case "grpc":
		v := t.GRPCSettings
		if v == nil {
			return Server{}, false
		}
		s.ServiceName, s.Authority, s.Mode = v.ServiceName, v.Authority, ""
		if len(v.Mode) > 0 && string(v.Mode) != "false" && json.Unmarshal(v.Mode, &s.Mode) != nil {
			return Server{}, false
		}
		if s.Mode == "gun" {
			s.Mode = ""
		}
		if v.MultiMode {
			s.Mode = "multi"
		}
	default:
		return Server{}, false
	}
	if s.Fragments, e = parseFragments(t.FinalMask); e != nil {
		return Server{}, false
	}
	return s, s.ValidForService()
}

func (c feedConfig) balance() (*Pool, bool) {
	if len(c.Routing.Balancers) != 1 || len(c.Outbounds) > MaxMembers+32 {
		return nil, false
	}
	b := c.Routing.Balancers[0]
	if b.Tag == "" || !strings.EqualFold(b.Strategy.Type, "leastLoad") || len(b.Selector) == 0 || len(b.Selector) > 32 || slices.Contains(b.Selector, "") {
		return nil, false
	}
	routed := false
	for _, r := range c.Routing.Rules {
		if r.BalancerTag == b.Tag {
			routed = true
		}
	}
	if !routed {
		return nil, false
	}
	var cfg struct {
		Expected  int
		Tolerance float64
		MaxRTT    string
		Baselines []string
	}
	if len(b.Strategy.Settings) > 0 && !decodeKnown(b.Strategy.Settings, &cfg) {
		return nil, false
	}
	p := &Pool{Expected: cfg.Expected, Tolerance: min(1, max(0, cfg.Tolerance)), MaxRTT: cfg.MaxRTT, Baselines: cfg.Baselines}
	if len(c.BurstObservatory) > 0 {
		var obs struct{ PingConfig json.RawMessage }
		if json.Unmarshal(c.BurstObservatory, &obs) != nil || (len(obs.PingConfig) > 0 && !decodeKnown(obs.PingConfig, &p.Ping)) {
			return nil, false
		}
	}
	seen := map[string]bool{}
	fallback := b.FallbackTag == ""
	for _, raw := range c.Outbounds {
		var o struct{ Tag, Protocol string }
		if json.Unmarshal(raw, &o) != nil {
			return nil, false
		}
		if o.Tag == "" {
			continue
		}
		if seen[o.Tag] {
			return nil, false
		}
		seen[o.Tag] = true
		if o.Tag == b.FallbackTag {
			fallback = o.Protocol == "blackhole"
		}
		if !slices.ContainsFunc(b.Selector, func(prefix string) bool { return strings.HasPrefix(o.Tag, prefix) }) {
			continue
		}
		if len(p.Members) >= MaxMembers {
			return nil, false
		}
		s, ok := feedMember(raw)
		if !ok {
			return nil, false
		}
		p.Members = append(p.Members, s)
	}
	return p, fallback && p.valid()
}

// Match only unambiguous labels. Never replace a working link by a group
// or pick the first outbound of a malformed group.
func mergePools(rows []Server, data []byte) []Server {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || len(data) > maxBytes {
		return rows
	}
	if data[0] == '{' {
		data = append(append([]byte{'['}, data...), ']')
	}
	var configs []feedConfig
	if strict.Unmarshal(data, &configs, strict.MatchCaseInsensitiveNames(true)) != nil || len(configs) > maxServers {
		return rows
	}
	count := map[string]int{}
	index := map[string]int{}
	for i, r := range rows {
		if _, exists := index[r.Label]; exists {
			index[r.Label] = -1
		} else {
			index[r.Label] = i
		}
	}
	for _, c := range configs {
		count[strings.TrimSpace(c.Remarks)]++
	}
	for _, c := range configs {
		label := strings.TrimSpace(c.Remarks)
		if len(c.Routing.Balancers) == 0 || count[label] != 1 || label == "" || len(label) > 512 || !clean(label) || strings.Contains(label, "://") {
			continue
		}
		i, exists := index[label]
		if exists && (i < 0 || rows[i].Issue != "placeholder") {
			continue
		}
		p, ok := c.balance()
		s := Server{Scheme: "balancer", Label: label}
		if ok {
			s.Pool = p
		} else {
			s.Issue = "balance"
			s.UnsupportedKey = fmt.Sprintf("%x", sha256.Sum256([]byte("balance:"+label)))
		}
		if exists {
			rows[i] = s
		} else if len(rows) < maxServers {
			index[label] = len(rows)
			rows = append(rows, s)
		}
	}
	// Happ includes groups absent from the URI list. Follow the order of
	// all unambiguous JSON entries, including the ordinary servers and
	// separators. Keep unmatched URI rows next to their preceding anchor.
	var order []int
	anchored := make([]bool, len(rows))
	for _, c := range configs {
		label := strings.TrimSpace(c.Remarks)
		if i, ok := index[label]; ok && i >= 0 && label != "" && count[label] == 1 {
			order = append(order, i)
			anchored[i] = true
		}
	}
	if len(order) == 0 {
		return rows
	}
	ordered := make([]Server, 0, len(rows))
	for i := 0; i < len(rows) && !anchored[i]; i++ {
		ordered = append(ordered, rows[i])
	}
	for _, i := range order {
		ordered = append(ordered, rows[i])
		for j := i + 1; j < len(rows) && !anchored[j]; j++ {
			ordered = append(ordered, rows[j])
		}
	}
	return ordered
}
