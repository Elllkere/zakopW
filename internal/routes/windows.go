//go:build windows

package routes

import (
	"errors"
	"fmt"
	"golang.org/x/sys/windows"
	ip "golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"net"
	"net/netip"
	"zakopw/internal/policy"
)

const metric = 37
const backupMetric = 9000
const ProcessLease = 20

type Table struct {
	luid ip.LUID
	dual bool
}

func (t Table) lease() uint32 {
	if t.dual {
		return ProcessLease
	}
	return 90
}
func (t Table) metric(p netip.Prefix) uint32 {
	if t.dual && p.Bits() == 0 {
		return backupMetric
	}
	return metric
}

// Keep source-bound fallback routes separate from the compact destination set.
var backups = policy.Prefixes{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}

func (t Table) Managed(ps policy.Prefixes) policy.Prefixes {
	if !t.dual {
		return ps
	}
	return append(ps[:len(ps):len(ps)], backups...)
}

func Open(dual bool) (Table, error) {
	nic, err := net.InterfaceByName(policy.Adapter)
	if err != nil {
		return Table{}, err
	}
	luid, err := ip.LUIDFromIndex(uint32(nic.Index))
	if err != nil {
		return Table{}, err
	}
	row, err := luid.Interface()
	if err != nil {
		return Table{}, err
	}
	if row.Alias() != policy.Adapter || row.Type != ip.IfTypePropVirtual {
		return Table{}, fmt.Errorf("expected dedicated virtual adapter, got %s (%d)", row.Description(), row.Type)
	}
	for _, s := range []string{policy.Local4, policy.Local6} {
		addr := netip.MustParsePrefix(s)
		a, err := luid.IPAddress(addr.Addr())
		if err != nil {
			return Table{}, err
		}
		if int(a.OnLinkPrefixLength) != addr.Bits() {
			return Table{}, fmt.Errorf("wrong TUN address prefix")
		}
	}
	return Table{luid: luid, dual: dual}, nil
}

// PrepareOwnedTUN is called only after the client started and authenticated
// its own core. Never change the properties of external adapters.
func (t Table) PrepareOwnedTUN() error {
	if !t.dual {
		return fmt.Errorf("requires selective TUN")
	}
	for _, af := range []ip.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		row, err := t.luid.IPInterface(af)
		if err != nil {
			return err
		}
		if row.ForwardingEnabled || row.WeakHostSend || row.WeakHostReceive {
			row.ForwardingEnabled = false
			row.WeakHostSend = false
			row.WeakHostReceive = false
			if af == windows.AF_INET {
				row.SitePrefixLength = 0
			}
			if err = row.Set(); err != nil {
				return fmt.Errorf("prepare own TUN %d: %w", af, err)
			}
		}
	}
	return nil
}

func gateway(p netip.Prefix) netip.Addr {
	if p.Addr().Is4() {
		return netip.MustParseAddr("172.31.254.2")
	}
	return netip.MustParseAddr("fd73:616b:6f70::2")
}

// Coalesce notifications: the controller re-reads the whole table, never
// editing routes on a Windows notification thread. Keep periodic renewal as
// a fallback in case the OS misses a change.
func (t Table) Monitor() (<-chan struct{}, func() error, error) {
	changes := make(chan struct{}, 1)
	wake := func() {
		select {
		case changes <- struct{}{}:
		default:
		}
	}
	rc, err := ip.RegisterRouteChangeCallback(func(_ ip.MibNotificationType, r *ip.MibIPforwardRow2) {
		if r != nil && r.InterfaceLUID != t.luid {
			wake()
		}
	})
	if err != nil {
		return nil, nil, err
	}
	ic, err := ip.RegisterInterfaceChangeCallback(func(_ ip.MibNotificationType, _ *ip.MibIPInterfaceRow) { wake() })
	if err != nil {
		return nil, nil, errors.Join(err, rc.Unregister())
	}
	return changes, func() error { return errors.Join(ic.Unregister(), rc.Unregister()) }, nil
}

func (t Table) Check(want policy.Prefixes, owned map[netip.Prefix]bool) error {
	rows, err := ip.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil {
		return err
	}
	if t.dual {
		for i, af := range []ip.AddressFamily{windows.AF_INET, windows.AF_INET6} {
			tun, err := t.luid.IPInterface(af)
			if err != nil {
				return err
			}
			if !tun.Connected || tun.ForwardingEnabled || tun.WeakHostSend || tun.WeakHostReceive || tun.DisableDefaultRoutes {
				return fmt.Errorf("unsafe TUN interface family %d", af)
			}
			found := false
			best := uint64(backupMetric)
			for _, r := range rows {
				if r.InterfaceLUID == t.luid || r.DestinationPrefix.Prefix() != backups[i] || r.ValidLifetime == 0 {
					continue
				}
				link, e := r.InterfaceLUID.IPInterface(af)
				if e != nil || !link.Connected || link.DisableDefaultRoutes {
					continue
				}
				score := uint64(r.Metric) + uint64(link.Metric)
				if score < best {
					best = score
					found = !link.WeakHostSend && !link.ForwardingEnabled
				} else if score == best && (link.WeakHostSend || link.ForwardingEnabled) {
					found = false
				}
			}
			if !found {
				return fmt.Errorf("no preferred direct route for %s", backups[i])
			}
		}
	}
	return t.checkRows(rows, want, owned)
}

func (t Table) checkRows(rows []ip.MibIPforwardRow2, want policy.Prefixes, owned map[netip.Prefix]bool) error {
	if t.dual {
		n := len(want)
		if n < 2 || want[n-2] != backups[0] || want[n-1] != backups[1] {
			return fmt.Errorf("missing source-bound routes")
		}
		want = want[:n-2]
	}
	for _, p := range want {
		if p.Bits() <= 0 {
			return fmt.Errorf("invalid destination rule %s", p)
		}
	}
	for _, r := range rows {
		p := r.DestinationPrefix.Prefix()
		if r.InterfaceLUID == t.luid {
			if p.Bits() == 0 && !t.dual {
				return fmt.Errorf("unexpected TUN default")
			}
			if owned[p] && r.NextHop.Addr() == gateway(p) && r.Metric == t.metric(p) && r.Protocol == ip.RouteProtocolNetMgmt {
				continue
			}
			// A stale route on our adapter could capture a non-match.
			// Leave local connected/broadcast routes to the OS.
			if r.Protocol != ip.RouteProtocolLocal {
				return fmt.Errorf("unmanaged TUN route %s", p)
			}
		}
		// An equal or more specific competitor can divert part of the selection.
		if bits := want.CoveringBits(p.Addr()); bits >= 0 && bits <= p.Bits() {
			return fmt.Errorf("conflicting route %s on ifIndex %d", p, r.InterfaceIndex)
		}
	}
	return nil
}
func (t Table) Add(p netip.Prefix) error {
	var r ip.MibIPforwardRow2
	r.Init()
	r.InterfaceLUID = t.luid
	r.Protocol = ip.RouteProtocolNetMgmt
	if p.Bits() == 0 && !t.dual {
		return fmt.Errorf("default route forbidden")
	}
	r.Metric = t.metric(p)
	r.ValidLifetime = t.lease()
	r.PreferredLifetime = t.lease()
	if err := r.DestinationPrefix.SetPrefix(p); err != nil {
		return err
	}
	if err := r.NextHop.SetAddr(gateway(p)); err != nil {
		return err
	}
	return r.Create()
}
func (t Table) current(p netip.Prefix) (*ip.MibIPforwardRow2, error) {
	r, err := t.luid.Route(p, gateway(p))
	if err != nil {
		return nil, err
	}
	if r.Protocol != ip.RouteProtocolNetMgmt || r.Metric != t.metric(p) || r.ValidLifetime > t.lease() || r.Immortal || r.Publish {
		return nil, fmt.Errorf("route attributes changed: %s", p)
	}
	return r, nil
}
func (t Table) Renew(p netip.Prefix) error {
	r, err := t.current(p)
	if err != nil {
		return err
	}
	r.ValidLifetime = t.lease()
	r.PreferredLifetime = t.lease()
	return r.Set()
}
func (t Table) Delete(p netip.Prefix) error {
	r, err := t.current(p)
	if errors.Is(err, windows.ERROR_NOT_FOUND) {
		return nil
	}
	if err != nil {
		return err
	}
	return r.Delete()
}
