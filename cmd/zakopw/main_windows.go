package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"slices"
	"time"
	"zakopw/internal/desk"
	"zakopw/internal/dnsmanager"
	"zakopw/internal/driver"
	"zakopw/internal/health"
	"zakopw/internal/labweb"
	"zakopw/internal/layout"
	"zakopw/internal/policy"
	"zakopw/internal/routes"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func trialCommand(a []string) bool {
	if len(a) == 1 && (a[0] == "--dns-guard" || a[0] == "--dns-guard-patterns") {
		return true
	}
	if layout.XrayDesktop {
		return len(a) == 2 && (a[0] == "lab-service" || a[0] == "lab-install-service" || a[0] == "lab-remove-service")
	}
	return len(a) == 3 && a[0] == "lab-client"
}

func run(a []string) error {
	if layout.XrayLab && !layout.Pilot && (!layout.ControllerAllowed() || !trialCommand(a)) {
		return fmt.Errorf("Xray trial requires the dedicated Lab guest")
	}
	if layout.Pilot && (len(a) != 1 || (a[0] != "msi-service" && a[0] != "--dns-guard" && a[0] != "--dns-guard-patterns")) {
		return fmt.Errorf("start via the installed service")
	}
	if len(a) == 1 && a[0] == "lab-driver-status" && desk.Guest() {
		if e := driver.Check(); e != nil {
			fmt.Println(e)
			return nil
		}
		fmt.Println("wfp-driver-ready")
		return nil
	}
	if len(a) == 1 && a[0] == "msi-service" {
		return serviceCommand(a[0], "")
	}
	if len(a) == 2 && (a[0] == "lab-service" || a[0] == "lab-install-service" || a[0] == "lab-remove-service") {
		return serviceCommand(a[0], a[1])
	}
	if len(a) == 1 && a[0] == "lab-desktop" {
		root, e := desk.Root()
		if e != nil {
			return e
		}
		return runController(desk.Rules(root), desk.DB(root), true)
	}
	if len(a) > 0 && a[0] == "profiles" {
		return profileCommand(a[1:], os.Stdin, os.Stdout)
	}
	if len(a) == 3 && a[0] == "lab-client" {
		return runClient(a[1], a[2])
	}
	if len(a) == 1 && (a[0] == "--dns-guard" || a[0] == "--dns-guard-patterns") {
		return dnsmanager.RunGuest(a[0] == "--dns-guard-patterns")
	}
	if len(a) != 2 {
		return fmt.Errorf("usage: zakopw plan|render|render-dns|check-internet|lab-client|lab-routes|lab-dns|lab-failover|lab-online FILE.json")
	}
	if a[0] == "check-internet" {
		return checkInternet(a[1])
	}
	if a[0] == "lab-client" {
		return runClient(a[1], "")
	}
	p, err := policy.Read(a[1])
	if err != nil {
		return err
	}
	out := json.NewEncoder(os.Stdout)
	if a[0] == "lab-dns" || a[0] == "render-dns" {
		p, err = p.LiveDNS()
		if err != nil {
			return err
		}
	}
	out.SetIndent("", "  ")
	switch a[0] {
	case "plan":
		return out.Encode(p)
	case "render", "render-dns":
		port := 15353
		if a[0] == "render-dns" {
			port = 53
		}
		cfg, e := p.XrayCore(port, trialOrdered)
		if e != nil {
			return e
		}
		cfg["log"].(policy.Object)["loglevel"] = "info"
		return out.Encode(cfg)
	case "lab-routes", "lab-dns", "lab-failover", "lab-online":
		if a[0] != "lab-routes" && !p.WFP() {
			return fmt.Errorf("%s requires the WFP guest profile", a[0])
		}
		if p.Mode != "selective" {
			return fmt.Errorf("only selective routes supported")
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		table, err := routes.Open(p.WFP())
		if err != nil {
			return err
		}
		return watch(ctx, a[1], p, table, a[0], nil)
	default:
		return fmt.Errorf("unknown command %q", a[0])
	}
}
func watch(ctx context.Context, path string, p policy.Plan, table routes.Table, mode string, ready func()) (err error) {
	c := &routes.Controller{Backend: table}
	interval := 25 * time.Second
	var exited <-chan struct{}
	var changed <-chan struct{}
	var cleanup error
	var wfp *wfpLease
	var dns *dnsLease
	if p.WFP() {
		var stop func() error
		changed, stop, err = table.Monitor()
		if err != nil {
			return errors.Join(desk.ErrRoutes, err)
		}
		defer func() { err = errors.Join(err, stop()) }()
		if err = table.Check(table.Managed(p.Routes), nil); err != nil {
			return errors.Join(desk.ErrRoutes, err)
		}
		l, e := startWFP(ctx, p)
		if e != nil {
			return errors.Join(desk.ErrWFP, e)
		}
		defer func() { err = errors.Join(err, l.close(cleanup == nil)) }()
		exited = l.done
		wfp = l
		interval = 5 * time.Second
	}
	defer func() { cleanup = c.Close(); err = errors.Join(err, cleanup) }()
	var ticks <-chan time.Time
	var checker *health.Checker
	var pending <-chan linkResults
	var round int
	var standby *labStandby
	if mode == "lab-failover" || mode == "lab-online" {
		period := 800 * time.Millisecond
		if mode == "lab-online" {
			check, e := labweb.Checker(1500 * time.Millisecond)
			if e != nil {
				return e
			}
			checker = &check
			period = 3500 * time.Millisecond
		}
		standby, err = openStandby()
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, standby.close()) }()
		tick := time.NewTicker(period)
		defer tick.Stop()
		ticks = tick.C
	}
	if err = c.Sync(table.Managed(p.Routes)); err != nil {
		return errors.Join(desk.ErrRoutes, err)
	}
	var dnsExited <-chan struct{}
	var dnsStalled <-chan struct{}
	// The standalone lab can publish preloaded DNS sets during a live
	// edit. Managed sessions replace the core when the rules change.
	if mode == "lab-dns" && (ready == nil || p.NeedsLocalDNS()) {
		marker := p.DomainMarker()
		if e := waitSet(ctx, marker, p.FakeRange4(), "127.0.0.1:53"); e != nil {
			return errors.Join(desk.ErrLocalDNS, e)
		}
		var e error
		dns, e = startDNS(ctx, p)
		if e != nil {
			return errors.Join(desk.ErrDNSRules, e)
		}
		defer func() { err = errors.Join(err, dns.close()) }()
		dnsExited = dns.done
		if ready != nil {
			// A managed session replaces its entire core on rule changes.
			// Never probe an old marker during a live lab ruleset update.
			monitor, stop := context.WithCancel(ctx)
			defer stop()
			pool := p.FakeRange4()
			dnsStalled = monitorLocalDNS(monitor, 3*time.Second, func(ctx context.Context) bool {
				probe, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
				defer cancel()
				return waitSet(probe, marker, pool, "127.0.0.1:53") == nil
			})
		}
	}
	if ready != nil {
		ready()
	} else {
		fmt.Println("active routes:", len(p.Routes), "Ctrl+C to clean up")
	}
	reload := time.NewTicker(250 * time.Millisecond)
	defer reload.Stop()
	renew := time.NewTicker(interval)
	var nextLookup time.Time
	defer renew.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-exited:
			return fmt.Errorf("WFP helper exited unexpectedly")
		case <-dnsExited:
			return fmt.Errorf("DNS manager exited unexpectedly")
		case <-dnsStalled:
			return desk.ErrLocalDNS
		case <-ticks:
			if pending == nil {
				round++
				pending = pollLinks(ctx, checker, round)
			}
		case results := <-pending:
			pending = nil
			if err = standby.apply(results); err != nil {
				return err
			}
		case <-changed:
			if err = c.Sync(table.Managed(p.Routes)); err != nil {
				return fmt.Errorf("network changed: %w", err)
			}
		case <-renew.C:
			if wfp != nil {
				if e := driver.Check(); e != nil {
					return e
				}
			}
			if err = c.Sync(table.Managed(p.Routes)); err != nil {
				return err
			}
			if err = c.Renew(); err != nil {
				return err
			}
		case <-reload.C:
			if wfp != nil && wfp.active > 0 {
				if e := wfp.retire(nil); e != nil {
					return e
				}
				if wfp.active == 0 {
					fmt.Fprintln(os.Stderr, "retirement clean")
				}
			}
			// Ordered actions are compiled into the running core. Only a
			// controller Reload may replace them and the capture union together.
			if p.Rules != nil {
				if len(p.ProcessNames) == 0 {
					continue
				}
				next := p
				if time.Now().After(nextLookup) {
					nextLookup = time.Now().Add(5 * time.Second)
					next = preloadApps(p, "", lookupFor(ctx))
				}
				next, e := discoverApps(next)
				if e != nil {
					return e
				}
				if !slices.Equal(next.Processes, p.Processes) {
					if e = validateApps(next); e != nil {
						return e
					}
					if e = wfp.update(next); e != nil {
						return e
					}
					p = next
					rememberApps(p, cacheFor(ctx))
				}
				continue
			}
			if ready != nil || layout.XrayLab {
				// Controllers replace the complete session on reload.
				continue
			}
			next, e := policy.ReadFor(path, p.Server, p.Proxy)
			if e != nil {
				fmt.Fprintln(os.Stderr, "keeping previous policy:", e)
				continue
			}
			if next.Rules != nil {
				continue
			}
			if dns != nil {
				next, e = next.LiveDNS()
				if e != nil {
					fmt.Fprintln(os.Stderr, "keeping previous policy:", e)
					continue
				}
			}
			domains := !p.SameDomains(next)
			if p.WFP() != next.WFP() || next.FakeRange4() != p.FakeRange4() || next.Mode != p.Mode || next.Server != p.Server || next.Resolver != p.Resolver || !next.DNS.Equal(p.DNS) || (domains && dns == nil) {
				fmt.Fprintln(os.Stderr, "incompatible profile, keeping previous policy")
				continue
			}
			if !domains && slices.Equal(next.Routes, p.Routes) && slices.Equal(next.Apps(), p.Apps()) {
				continue
			}
			start := time.Now()
			rejected, fatal := applyRules(ctx, dns, p, next, c, table, wfp)
			if fatal != nil {
				return fatal
			}
			if rejected != nil {
				fmt.Fprintln(os.Stderr, "keeping previous policy:", rejected)
				continue
			}
			p = next
			fmt.Printf("UPDATED apps=%d domains=%d routes=%d elapsed=%v\n", len(p.Apps()), len(p.Domains), len(p.Routes), time.Since(start))
		}
	}
}
