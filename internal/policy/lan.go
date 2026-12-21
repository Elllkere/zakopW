package policy

import (
	"errors"
	"net/netip"
)

// LANProxy is local to this PC. The explicit IPv4 wildcard listens on all
// interfaces. Xray also restricts proxy traffic by source address.
type LANProxy struct {
	Enabled bool   `json:"enabled"`
	Address string `json:"address"`
	Port    int    `json:"port"`
}

func (l LANProxy) Validate() error {
	if l == (LANProxy{}) {
		return nil
	}
	ip, err := netip.ParseAddr(l.Address)
	if err != nil || !ip.Is4() || (!ip.IsUnspecified() && !ip.IsPrivate() && l.Address != "127.0.0.1") ||
		netip.MustParsePrefix(Local4).Contains(ip) {
		return errors.New("Укажите частный IPv4-адрес этого ПК или 127.0.0.1.")
	}
	if l.Port < 1024 || l.Port > 65535 {
		return errors.New("Укажите порт от 1024 до 65535.")
	}
	return nil
}

func (l LANProxy) Active() LANProxy {
	if !l.Enabled {
		return LANProxy{}
	}
	return l
}
