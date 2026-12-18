package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
	"zakopw/internal/policy"
	"zakopw/internal/routes"
)

// A rejected draft can be retried. Unconfirmed writes or failed rollback
// require closing the session instead of claiming the old rules still hold.
func applyRules(ctx context.Context, old, next policy.Plan, c *routes.Controller, table routes.Table, wfp *wfpLease, dns *dnsLease) (rejected, fatal error) {
	paths := !slices.Equal(old.Routes, next.Routes)
	apps := !slices.Equal(old.Apps(), next.Apps())
	domains := !slices.Equal(old.Domains, next.Domains)
	var drop retirement
	if wfp != nil {
		if e := validateApps(next); e != nil {
			return e, nil
		}
		if e := c.Renew(); e != nil {
			return nil, e
		}
		var flows []coreFlow
		if dns != nil {
			probe, stop := context.WithTimeout(ctx, 2*time.Second)
			var e error
			flows, e = coreCall(probe, "")
			stop()
			if e != nil {
				return fmt.Errorf("snapshot core: %w", e), nil
			}
		}
		pathsList, eps, e := wfp.snapshot(old, next)
		if e != nil {
			return nil, e
		}
		drop = planRetirement(old, next, pathsList, eps, flows)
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
		if e := replaceSet(ctx, next); e != nil {
			undo := replaceSet(ctx, old)
			if changed {
				undo = errors.Join(undo, wfp.update(old))
			}
			return e, errors.Join(undo, restore())
		}
		if e := dns.publish(ctx, next); e != nil {
			// The guard owns every namespace and rolls back on pipe closure.
			return nil, fmt.Errorf("cannot confirm system DNS transition: %w", e)
		}
	}
	if wfp != nil {
		if e := drop.close(ctx, wfp); e != nil {
			return nil, e
		}
	}
	return nil, nil
}
