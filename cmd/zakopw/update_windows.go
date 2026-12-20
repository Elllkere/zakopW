package main

import (
	"context"
	"errors"
	"os"
	"slices"
	"zakopw/internal/layout"
	"zakopw/internal/policy"
	"zakopw/internal/routes"
)

// A rejected draft can be retried. Unconfirmed writes or failed rollback
// require closing the session instead of claiming the old rules still hold.
func applyRules(ctx context.Context, dns *dnsLease, old, next policy.Plan, c *routes.Controller, table routes.Table, wfp *wfpLease) (rejected, fatal error) {
	paths := !slices.Equal(old.Routes, next.Routes)
	apps := !slices.Equal(old.Apps(), next.Apps())
	domains := !slices.Equal(old.Domains, next.Domains)
	if domains {
		// Only the isolated NRPT fixture preloads a finite list of DNS sets.
		// The desktop always swaps the session and never enters this path.
		if dns == nil || !layout.ControllerAllowed() || layout.Pilot || os.Getenv("ZAKOPW_LAB_PRELOADED_DNS") != "1" || len(next.Keywords)+len(next.Patterns) > 0 {
			return errors.New("domain changes require a session reload"), nil
		}
		if e := waitSet(ctx, next.DomainMarker(), next.FakeRange4(), "127.0.0.1:53"); e != nil {
			return e, nil
		}
	}
	var drop []int
	if wfp != nil {
		if e := validateApps(next); e != nil {
			return e, nil
		}
		if e := c.Renew(); e != nil {
			return nil, e
		}
		pathsList, eps, e := wfp.snapshot(old, next)
		if e != nil {
			return nil, e
		}
		drop = planRetirement(old, next, pathsList, eps)
	}
	if paths {
		if e := c.Sync(table.Managed(next.Routes)); e != nil {
			return e, c.Sync(table.Managed(old.Routes))
		}
	}
	restore := func() error {
		if paths {
			return c.Sync(table.Managed(old.Routes))
		}
		return nil
	}
	changed := wfp != nil && (paths || apps)
	if changed {
		if e := wfp.update(next); e != nil {
			if errors.Is(e, errRejected) {
				return e, restore()
			}
			return nil, e
		}
	}
	if domains {
		if e := dns.publish(ctx, next); e != nil {
			return nil, e
		}
	}
	if wfp != nil {
		if e := wfp.retire(drop); e != nil {
			return nil, e
		}
	}
	return nil, nil
}
