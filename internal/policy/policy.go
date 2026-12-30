// Package policy compiles destination and guest-only application rules.
package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"
)

const (
	Local4 = "172.31.254.1/30"
	Local6 = "fd73:616b:6f70::1/126"
	// Windows and router pools must not overlap. RouterFake4 is for explicit legacy profiles.
	Fake4       = "192.0.2.0/24"
	RouterFake4 = "198.18.0.0/15"
	Fake6       = "2001:2::/48"
)

func (c Config) FakeRange4() string {
	if c.FakeIPv4 == RouterFake4 {
		return RouterFake4
	}
	return Fake4
}

type Config struct {
	GlobalBypass GlobalBypass   `json:"global_bypass,omitzero"`
	AdvancedMode bool           `json:"advanced_mode,omitempty"`
	LAN          LANProxy       `json:"lan,omitzero"`
	DNS          DNSSettings    `json:"dns,omitzero"`
	DomainSyntax string         `json:"domain_syntax,omitempty"`
	Rules        []Rule         `json:"rules,omitempty"`
	FakeIPv4     string         `json:"fake_ipv4,omitempty"`
	Mode         string         `json:"mode"`
	Server       netip.AddrPort `json:"server"`
	Resolver     netip.Addr     `json:"resolver"`
	Prefixes     []string       `json:"prefixes"`
	Domains      []string       `json:"domains"`
	Process      string         `json:"process,omitempty"`
	Processes    []string       `json:"processes,omitempty"`
}

// An explicit empty list keeps the WFP session available for later edits.
func (c Config) WFP() bool { return c.Process != "" || c.Processes != nil }
func (c Config) Apps() []string {
	if c.Process != "" {
		return []string{c.Process}
	}
	return c.Processes
}

type Balance struct {
	Endpoints []netip.AddrPort
	Members   []Object
	Ping      Object
	Settings  Object
}
type RuleProxy struct {
	Connection string
	Server     netip.AddrPort
	Proxy      Object
	Balance    *Balance
}
type Plan struct {
	filteredDNS        []string
	RuleProxies        []RuleProxy      `json:"-"`
	Downloads          []netip.AddrPort `json:"-"`
	Balance            *Balance         `json:"-"`
	Keywords, Patterns []string
	Config
	ProcessNames   []string `json:"-"`
	IPv4OnlyUplink bool     `json:"-"`
	// Session-only, never serialize credentials into plans or rules.
	Proxy                     Object `json:"-"`
	Routes                    Prefixes
	Exact, Suffix, Subdomains []string
}

func Read(path string) (Plan, error) {
	return ReadFor(path, netip.AddrPort{}, nil)
}

// ReadFor pins the selected endpoint across live routing edits. A file
// used with a catalog may omit the legacy inline SOCKS5 address.
func ReadFor(path string, endpoint netip.AddrPort, proxy Object) (Plan, error) {
	return ReadWithResolver(path, endpoint, proxy, netip.Addr{})
}
func ReadWithResolver(path string, endpoint netip.AddrPort, proxy Object, resolver netip.Addr) (Plan, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Plan{}, err
	}
	return parseFor(b, endpoint, proxy, resolver)
}
func Parse(b []byte) (Plan, error) {
	return parseFor(b, netip.AddrPort{}, nil, netip.Addr{})
}
func parseFor(b []byte, endpoint netip.AddrPort, proxy Object, resolver netip.Addr) (Plan, error) {
	var c Config
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return Plan{}, err
	}
	if d.Decode(new(any)) != io.EOF {
		return Plan{}, fmt.Errorf("extra JSON data")
	}
	return c.CompileFor(endpoint, proxy, resolver)
}
func (c Config) CompileFor(endpoint netip.AddrPort, proxy Object, resolver netip.Addr) (Plan, error) {
	if err := c.UpgradeDomains(); err != nil {
		return Plan{}, err
	}
	if !c.AdvancedMode && len(ConnectionIDs(c.Rules)) != 0 {
		c.Rules = slices.Clone(c.Rules)
		clearConnections(c.Rules)
	}
	if resolver.IsValid() {
		c.Resolver = resolver
	}
	if proxy != nil {
		c.Server = endpoint
		// The desktop file retains inactive rules for the next selective session.
		if resolver.IsValid() && c.Mode == "global" {
			c.Rules = nil
		}
	}
	p, err := Compile(c)
	p.Proxy = proxy
	return p, err
}

type Prefixes []netip.Prefix

// Compact never fills gaps. After sorting, the last retained interval is
// the only possible parent of the next prefix.
func Compact(ps Prefixes) Prefixes {
	slices.SortFunc(ps, netip.Prefix.Compare)
	out := ps[:0]
	for _, p := range ps {
		if len(out) == 0 || !out[len(out)-1].Contains(p.Addr()) {
			out = append(out, p)
		}
	}
	return out
}
func (ps Prefixes) Contains(a netip.Addr) bool {
	return ps.CoveringBits(a) >= 0
}

// CoveringBits returns -1 for a miss in a compacted table.
func (ps Prefixes) CoveringBits(a netip.Addr) int {
	i, _ := slices.BinarySearchFunc(ps, a, func(p netip.Prefix, a netip.Addr) int { return p.Addr().Compare(a) })
	if i < len(ps) && ps[i].Addr() == a {
		return ps[i].Bits()
	}
	if i > 0 && ps[i-1].Contains(a) {
		return ps[i-1].Bits()
	}
	return -1
}

func Compile(c Config) (Plan, error) {
	if err := c.LAN.Validate(); err != nil {
		return Plan{}, err
	}
	if err := c.DNS.Validate(); err != nil {
		return Plan{}, err
	}
	if c.Rules != nil {
		return compileOrdered(c)
	}
	var p Plan
	if c.FakeIPv4 != "" && (c.Mode != "selective" || len(c.Domains) == 0 || (c.FakeIPv4 != RouterFake4 && c.FakeIPv4 != Fake4)) {
		return p, fmt.Errorf("expected a supported lab FakeIP pool and selective domain rules")
	}
	if c.Mode != "selective" && c.Mode != "global" {
		return p, fmt.Errorf("mode must be selective or global")
	}
	if c.Server.Port() == 0 {
		return p, fmt.Errorf("invalid SOCKS5 port")
	}
	for _, ip := range []netip.Addr{c.Server.Addr(), c.Resolver} {
		if !ip.IsGlobalUnicast() || ip.Is4In6() || ip.Zone() != "" {
			return p, fmt.Errorf("expected unicast IP: %v", ip)
		}
		for _, s := range []string{Local4, Local6, RouterFake4, c.FakeRange4(), Fake6} {
			if netip.MustParsePrefix(s).Contains(ip) {
				return p, fmt.Errorf("reserved endpoint %v", ip)
			}
		}
	}
	if c.Mode == "global" {
		if err := c.GlobalBypass.Validate(c.Server, c.Resolver); err != nil {
			return p, err
		}
		c.GlobalBypass = c.GlobalBypass.Active()
	}
	if c.Mode == "global" && (len(c.Prefixes)+len(c.Domains) > 0 || c.WFP()) {
		return p, fmt.Errorf("global does not accept selective rules")
	}
	if c.Process != "" && c.Processes != nil {
		return p, fmt.Errorf("use process or processes, not both")
	}
	if len(c.Processes) > 32 {
		return p, fmt.Errorf("maximum 32 applications")
	}
	seen := map[string]bool{}
	for _, app := range c.Apps() {
		path := strings.ToLower(app)
		if len(app) > 4096 || seen[path] || strings.IndexFunc(app, func(r rune) bool { return r < 32 }) >= 0 {
			return p, fmt.Errorf("duplicate or oversized EXE path")
		}
		seen[path] = true
		if len(path) < 7 || path[0] < 'a' || path[0] > 'z' || path[1:3] != ":\\" || !strings.HasSuffix(path, ".exe") || strings.ContainsAny(path[2:], "/:*?\"<>|\x00\r\n") {
			return p, fmt.Errorf("expected a full local EXE path")
		}
		parts := strings.Split(path[3:], "\\")
		for _, part := range parts {
			if part == "" || strings.TrimRight(part, ". ") != part {
				return p, fmt.Errorf("noncanonical process path")
			}
		}
		switch parts[len(parts)-1] {
		case "xray.exe", "zakopw.exe", "wfp-route.exe":
			return p, fmt.Errorf("cannot select a routing component")
		}
	}
	p.Config = c
	for _, s := range c.Prefixes {
		v, err := netip.ParsePrefix(s)
		if err != nil {
			a, err := netip.ParseAddr(s)
			if err != nil || a.Zone() != "" {
				return Plan{}, fmt.Errorf("bad IP: %s", s)
			}
			v = netip.PrefixFrom(a, a.BitLen())
		}
		if v != v.Masked() || v.Addr().Is4In6() || v.Bits() < 8 || (!v.Addr().Is4() && v.Bits() < 16) || !v.Addr().IsGlobalUnicast() {
			return Plan{}, fmt.Errorf("noncanonical or unsafe lab prefix %s", s)
		}
		for _, r := range []string{Local4, Local6, RouterFake4, c.FakeRange4(), Fake6, "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "0.0.0.0/8", "::/96", "::ffff:0:0/96", "fe80::/10", "ff00::/8"} {
			if v.Overlaps(netip.MustParsePrefix(r)) {
				return Plan{}, fmt.Errorf("%s overlaps reserved %s", v, r)
			}
		}
		if v.Contains(c.Server.Addr()) || v.Contains(c.Resolver) {
			return Plan{}, fmt.Errorf("recursive capture via %s", v)
		}
		p.Routes = append(p.Routes, v)
	}
	for _, raw := range c.Domains {
		s := strings.ToLower(strings.TrimSuffix(raw, "."))
		dest := &p.Exact
		if strings.HasPrefix(s, "*.") {
			dest = &p.Subdomains
			s = s[2:]
		} else if strings.HasPrefix(s, ".") {
			dest = &p.Suffix
			s = s[1:]
		}
		if err := checkHost(s); err != nil {
			return Plan{}, err
		}
		*dest = append(*dest, s)
	}
	if len(c.Domains) > 0 {
		p.Routes = append(p.Routes, netip.MustParsePrefix(c.FakeRange4()), netip.MustParsePrefix(Fake6))
	}
	p.Routes = Compact(p.Routes)
	if err := c.DNS.checkRoutes(p.Routes); err != nil {
		return Plan{}, err
	}
	if c.WFP() && len(p.Routes) > 256 {
		return Plan{}, fmt.Errorf("guest WFP profile exceeds helper limits")
	}
	return p, nil
}
func checkHost(s string) error {
	if _, err := netip.ParseAddr(s); err == nil || len(s) > 253 || !strings.Contains(s, ".") {
		return fmt.Errorf("bad domain %q", s)
	}
	for _, l := range strings.Split(s, ".") {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return fmt.Errorf("bad label %q", s)
		}
		for _, ch := range l {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
				return fmt.Errorf("use ASCII/IDNA: %q", s)
			}
		}
	}

	return nil
}
