package policy

import (
	"errors"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

type DNSProvider struct {
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Address  string `json:"address"`
	IP       string `json:"ip,omitempty"`
}

var (
	ErrDNSName    = errors.New("Укажите уникальное имя DNS-провайдера до 48 символов.")
	ErrDNSAddress = errors.New("Проверьте адрес DNS, протокол и порт.")
	ErrDNSIP      = errors.New("Укажите IP DNS-сервера для прямого подключения по имени.")
	ErrDNSPin     = errors.New("Проверьте IP DNS-сервера. Для адреса с IP отдельный IP не нужен.")
	ErrDNSBackup  = errors.New("Основной и резервный DNS должны различаться.")
)

type dnsEndpoint struct {
	addr, name, path string
	port             uint16
}

func validDNSIP(ip netip.Addr) bool {
	if !ip.IsGlobalUnicast() || ip.Is4In6() || ip.Zone() != "" {
		return false
	}
	for _, network := range []string{Local4, Local6, RouterFake4, Fake4, Fake6, "0.0.0.0/8", "240.0.0.0/4", "::/96"} {
		if netip.MustParsePrefix(network).Contains(ip) {
			return false
		}
	}
	return true
}

func (p DNSProvider) parse() (dnsEndpoint, error) {
	var ep dnsEndpoint
	if p.Name == "" || strings.TrimSpace(p.Name) != p.Name || !utf8.ValidString(p.Name) || utf8.RuneCountInString(p.Name) > 48 || strings.IndexFunc(p.Name, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 || strings.EqualFold(p.Name, "google") || strings.EqualFold(p.Name, "cloudflare") {
		return ep, ErrDNSName
	}
	raw := p.Address
	if len(raw) == 0 || len(raw) > 2048 || strings.ContainsAny(raw, "?#\\") || strings.IndexFunc(raw, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return ep, ErrDNSAddress
	}
	switch p.Protocol {
	case "https":
		ep.port = 443
	case "tls":
		ep.port = 853
	case "udp", "tcp":
		ep.port = 53
	default:
		return ep, ErrDNSAddress
	}
	if p.Protocol != "https" && !strings.Contains(raw, "://") {
		if ip, err := netip.ParseAddr(raw); err == nil && ip.Is6() {
			raw = "[" + raw + "]"
		}
		raw = p.Protocol + "://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != p.Protocol || u.User != nil || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") || strings.Contains(u.Host, "%") {
		return ep, ErrDNSAddress
	}
	if port := u.Port(); port != "" {
		v, err := strconv.ParseUint(port, 10, 16)
		if err != nil || v == 0 {
			return ep, ErrDNSAddress
		}
		ep.port = uint16(v)
	}
	if p.Protocol == "https" {
		if strings.IndexFunc(u.Path, unicode.IsControl) >= 0 {
			return ep, ErrDNSAddress
		}
		ep.path = u.EscapedPath()
		if ep.path == "" {
			ep.path = "/dns-query"
		}
	} else if u.Path != "" {
		return ep, ErrDNSAddress
	}
	host := strings.ToLower(u.Hostname())
	ep.addr = host
	if ip, err := netip.ParseAddr(host); err == nil {
		if !validDNSIP(ip) {
			return ep, ErrDNSAddress
		}
		if p.IP != "" {
			return ep, ErrDNSPin
		}
		ep.addr = ip.String()
	} else {
		if (p.Protocol != "https" && p.Protocol != "tls") || checkHost(host) != nil || strings.Contains(u.Host, "[") || strings.Trim(host, ".0123456789") == "" || strings.HasSuffix(host, ".localhost") {
			return ep, ErrDNSAddress
		}
		if p.IP != "" {
			pin, err := netip.ParseAddr(p.IP)
			if err != nil || !validDNSIP(pin) {
				return ep, ErrDNSPin
			}
			ep.addr = pin.String()
		}
	}
	if p.Protocol == "tls" || p.Protocol == "https" {
		ep.name = host
	}
	return ep, nil
}

func (d DNSSettings) backupID() string {
	if d.Backup != "" {
		return d.Backup
	}
	if d.Provider == "cloudflare" {
		return "google"
	}
	return "cloudflare"
}

func (d DNSSettings) endpoint(id string) (dnsEndpoint, error) {
	var p DNSProvider
	switch id {
	case "cloudflare", "google":
		host := "cloudflare-dns.com"
		addr := "1.1.1.1"
		if d.Protocol == "tls" {
			host = "one.one.one.one"
		}
		if id == "google" {
			addr, host = "8.8.8.8", "dns.google"
		}
		p = DNSProvider{Name: "preset", Protocol: d.Protocol, Address: addr}
		if d.Protocol == "https" {
			p.Address = "https://" + host + "/dns-query"
			p.IP = addr
		}
		if d.Protocol == "tls" {
			p.Address = host
			p.IP = addr
		}
	default:
		for _, item := range d.Custom {
			if item.Protocol == d.Protocol && id == "custom:"+item.Name {
				p = item
				break
			}
		}
		if p.Name == "" {
			return dnsEndpoint{}, ErrDNS
		}
	}
	ep, err := p.parse()
	if err == nil && d.Route == "direct" {
		if _, e := netip.ParseAddr(ep.addr); e != nil {
			return ep, ErrDNSIP
		}
	}
	return ep, err
}

func (d DNSSettings) Validate() error {
	if len(d.Custom) > 64 {
		return errors.New("Можно сохранить до 64 DNS-провайдеров.")
	}
	for i, item := range d.Custom {
		if _, err := item.parse(); err != nil {
			return err
		}
		for _, previous := range d.Custom[:i] {
			if previous.Protocol == item.Protocol && strings.EqualFold(previous.Name, item.Name) {
				return ErrDNSName
			}
		}
	}
	switch d.Protocol {
	case "", "system":
		if d.Provider != "" || d.Route != "" || d.Fallback || d.Backup != "" {
			return ErrDNS
		}
		return nil
	case "https", "tls", "udp", "tcp":
		if d.Route != "proxy" && d.Route != "direct" {
			return ErrDNS
		}
	default:
		return ErrDNS
	}
	primary, err := d.endpoint(d.Provider)
	if err != nil {
		return err
	}
	if !d.Fallback {
		if d.Backup != "" {
			return ErrDNS
		}
		return nil
	}
	backup, err := d.endpoint(d.backupID())
	if err != nil {
		return err
	}
	if primary == backup || (primary.name != "" && primary.name == backup.name && primary.port == backup.port && primary.path == backup.path && (primary.addr == primary.name || backup.addr == backup.name)) {
		return ErrDNSBackup
	}
	return nil
}

// Send only the endpoints the running network service needs.
func (d DNSSettings) Active() DNSSettings {
	list := d.Custom
	d.Custom = nil
	for _, item := range list {
		id := "custom:" + item.Name
		if item.Protocol == d.Protocol && (d.Provider == id || d.Fallback && d.backupID() == id) {
			d.Custom = append(d.Custom, item)
		}
	}
	return d
}
