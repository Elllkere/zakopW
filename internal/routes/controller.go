// Package routes reconciles an exclusive set of temporary routes.
package routes

import (
	"errors"
	"fmt"
	"net/netip"
	"zakopw/internal/policy"
)

type Backend interface {
	Check(policy.Prefixes, map[netip.Prefix]bool) error
	Add(netip.Prefix) error
	Delete(netip.Prefix) error
	Renew(netip.Prefix) error
}

type Controller struct {
	Backend Backend
	owned   map[netip.Prefix]bool
}

func (c *Controller) drop(ps []netip.Prefix) error {
	var result error
	for _, p := range ps {
		if err := c.Backend.Delete(p); err != nil {
			result = errors.Join(result, fmt.Errorf("delete %s: %w", p, err))
		} else {
			delete(c.owned, p)
		}
	}
	return result
}

// Sync adds before removing. Only a successful Create conveys ownership.
// Failed cleanup stays in the ledger for the next cleanup attempt.
func (c *Controller) Sync(want policy.Prefixes) error {
	if c.owned == nil {
		c.owned = make(map[netip.Prefix]bool)
	}
	if err := c.Backend.Check(want, c.owned); err != nil {
		return err
	}
	keep := make(map[netip.Prefix]bool, len(want))
	var added, stale []netip.Prefix
	for _, p := range want {
		keep[p] = true
		if c.owned[p] {
			continue
		}
		if err := c.Backend.Add(p); err != nil {
			return errors.Join(fmt.Errorf("add %s: %w", p, err), c.drop(added))
		}
		c.owned[p] = true
		added = append(added, p)
	}
	for p := range c.owned {
		if !keep[p] {
			stale = append(stale, p)
		}
	}
	return c.drop(stale)
}
func (c *Controller) Renew() error {
	for p := range c.owned {
		if err := c.Backend.Renew(p); err != nil {
			return fmt.Errorf("renew %s: %w", p, err)
		}
	}
	return nil
}
func (c *Controller) Close() error {
	ps := make([]netip.Prefix, 0, len(c.owned))
	for p := range c.owned {
		ps = append(ps, p)
	}
	return c.drop(ps)
}
